package ice

import "base:runtime"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import win "core:sys/windows"
import "core:time"

// Installing on Windows: a service of the service control manager. The program lies under Program Files, what it keeps
// under ProgramData, where only the system and administrators get at it.

foreign import service_advapi "system:Advapi32.lib"

@(private = "file")
Service_Table :: struct { name: win.LPCWSTR, main: proc "system" (count: win.DWORD, arguments: ^win.LPWSTR) }
@(private = "file")
Service_State :: struct { kind, state, accepts, exit_code, specific_code, checkpoint, wait: win.DWORD }
@(private = "file")
Service_Action :: struct { kind, delay: win.DWORD }
@(private = "file")
Service_Failure :: struct { reset: win.DWORD, message, command: win.LPCWSTR, count: win.DWORD, actions: [^]Service_Action }

@(default_calling_convention = "system", private = "file")
foreign service_advapi {
	StartServiceCtrlDispatcherW :: proc(table: [^]Service_Table) -> win.BOOL ---
	RegisterServiceCtrlHandlerExW :: proc(name: win.LPCWSTR, handler: proc "system" (control, kind: win.DWORD, data, more: rawptr) -> win.DWORD, more: rawptr) -> win.HANDLE ---
	SetServiceStatus :: proc(handle: win.HANDLE, state: ^Service_State) -> win.BOOL ---
	OpenSCManagerW :: proc(machine, database: win.LPCWSTR, access: win.DWORD) -> win.HANDLE ---
	OpenServiceW :: proc(manager: win.HANDLE, name: win.LPCWSTR, access: win.DWORD) -> win.HANDLE ---
	CreateServiceW :: proc(manager: win.HANDLE, name, shown: win.LPCWSTR, access, kind, start, error: win.DWORD, path, group: win.LPCWSTR, tag: ^win.DWORD, needs, account, password: win.LPCWSTR) -> win.HANDLE ---
	ChangeServiceConfigW :: proc(service: win.HANDLE, kind, start, error: win.DWORD, path, group: win.LPCWSTR, tag: ^win.DWORD, needs, account, password, shown: win.LPCWSTR) -> win.BOOL ---
	ChangeServiceConfig2W :: proc(service: win.HANDLE, what: win.DWORD, value: rawptr) -> win.BOOL ---
	StartServiceW :: proc(service: win.HANDLE, count: win.DWORD, arguments: rawptr) -> win.BOOL ---
	ControlService :: proc(service: win.HANDLE, control: win.DWORD, state: ^Service_State) -> win.BOOL ---
	QueryServiceStatus :: proc(service: win.HANDLE, state: ^Service_State) -> win.BOOL ---
	DeleteService :: proc(service: win.HANDLE) -> win.BOOL ---
	CloseServiceHandle :: proc(handle: win.HANDLE) -> win.BOOL ---
}

@(private = "file")
NAME :: "IceOdinService"
@(private = "file")
STOPPED :: 1
@(private = "file")
RUNNING :: 4
@(private = "file")
ALL_ACCESS :: 0xf01ff
@(private = "file")
DELETED_ALREADY :: 1072

@(private = "file")
program_folder :: proc() -> string {
	base := os.get_env("ProgramFiles", context.temp_allocator)
	return strings.concatenate({base != "" ? base : `C:\Program Files`, `\Ice Odin`}, context.temp_allocator)
}

@(private = "file")
service_folder :: proc() -> string {
	base := os.get_env("ProgramData", context.temp_allocator)
	return strings.concatenate({base != "" ? base : `C:\ProgramData`, `\Ice Odin`}, context.temp_allocator)
}

@(private = "file")
wide :: proc(text: string) -> win.LPCWSTR { return win.LPCWSTR(win.utf8_to_wstring(text, context.temp_allocator)) }

// Asks the service control manager, which anybody may.
service_presence :: proc() -> Service_Presence {
	CONNECT, QUERY :: 1, 4
	manager := OpenSCManagerW(nil, nil, CONNECT)
	if manager == nil do return .Unsupported
	defer CloseServiceHandle(manager)
	service := OpenServiceW(manager, wide(NAME), QUERY)
	if service == nil do return .Missing
	defer CloseServiceHandle(service)
	version, _ := os.read_entire_file(strings.concatenate({program_folder(), `\version`}, context.temp_allocator), context.temp_allocator)
	if string(version) != service_version() do return .Old
	state: Service_State
	return bool(QueryServiceStatus(service, &state)) && state.state == RUNNING ? .Running : .Stopped
}

// Both ask for the administrator in the way the system does it. `problem` is in words for the reader. They wait for the
// person at the keyboard, so never on the main thread.
service_install :: proc() -> (problem: string) { return ask(fmt.tprintf("service --install --owner %s", user_id())) }
service_remove :: proc() -> (problem: string) { return ask("service --remove") }

// Windows starts it for an administrator, and then nothing it prints comes back. So only its exit code counts.
@(private = "file")
ask :: proc(arguments: string) -> (problem: string) {
	path, err := os.get_executable_path(context.temp_allocator)
	if err != nil do return "Ice doesn’t find its own program."
	info := win.SHELLEXECUTEINFOW {
		cbSize = size_of(win.SHELLEXECUTEINFOW), fMask = win.SEE_MASK_NOCLOSEPROCESS, lpVerb = wide("runas"),
		lpFile = wide(path), lpParameters = wide(arguments), nShow = win.SW_HIDE,
	}
	if !win.ShellExecuteExW(&info) || info.hProcess == nil do return "Windows didn’t let Ice do that, so nothing has changed."
	defer win.CloseHandle(info.hProcess)
	win.WaitForSingleObject(info.hProcess, 2 * 60 * 1000)
	code: win.DWORD
	if !win.GetExitCodeProcess(info.hProcess, &code) || code != 0 do return arguments == "service --remove" ? "Windows couldn’t remove all of Ice’s service." : "Windows couldn’t start Ice’s service."
	return ""
}

service_asker :: proc() -> string { return user_id() }

@(private = "file")
stop :: proc(service: win.HANDLE) {
	STOP :: 1
	state: Service_State
	// There is a way to be told only since Windows 8, and it needs a thread that sleeps in a certain way. This is rare and short.
	for _ in 0 ..< 100 {
		// Again each time, because one that is still starting doesn't listen yet.
		ControlService(service, STOP, &state)
		if !QueryServiceStatus(service, &state) || state.state == STOPPED do return
		time.sleep(100 * time.Millisecond)
	}
}

service_install_here :: proc(owner: string) -> (problem: string) {
	CREATE :: 0xf003f
	manager := OpenSCManagerW(nil, nil, CREATE)
	if manager == nil do return "Windows didn’t let Ice add a service."
	defer CloseServiceHandle(manager)
	service := OpenServiceW(manager, wide(NAME), ALL_ACCESS)
	// Its program can’t be replaced while it runs.
	if service != nil do stop(service)
	folder := program_folder()
	os.make_directory(folder)
	path, err := os.get_executable_path(context.temp_allocator)
	at := max(strings.last_index_byte(path, '\\'), strings.last_index_byte(path, '/'))
	program := strings.concatenate({folder, `\ice.exe`}, context.temp_allocator)
	if err != nil || !service_copy(path, program) || !service_copy(strings.concatenate({path[:at + 1], "SDL3.dll"}, context.temp_allocator), strings.concatenate({folder, `\SDL3.dll`}, context.temp_allocator)) || !service_write(strings.concatenate({folder, `\version`}, context.temp_allocator), transmute([]u8)service_version()) {
		if service != nil do CloseServiceHandle(service)
		return "Ice couldn’t be copied to Program Files."
	}
	if owner == "" || !service_folder_make(service_folder()) || !service_write(strings.concatenate({service_folder(), `\owner`}, context.temp_allocator), transmute([]u8)owner) {
		if service != nil do CloseServiceHandle(service)
		return "Ice couldn’t write to ProgramData."
	}
	OWN_PROCESS, AUTO_START, ERROR_NORMAL :: 0x10, 2, 1
	command := wide(fmt.tprintf(`"%s" service`, program))
	// What checks connections for Windows has to run before Ice can hand it filters. The list ends with two zeros.
	needs := cstring16(win.L("BFE\x00"))
	if service == nil {
		service = CreateServiceW(manager, wide(NAME), wide("Ice"), ALL_ACCESS, OWN_PROCESS, AUTO_START, ERROR_NORMAL, command, nil, nil, needs, nil, nil)
	} else {
		ChangeServiceConfigW(service, OWN_PROCESS, AUTO_START, ERROR_NORMAL, command, nil, nil, needs, nil, nil, wide("Ice"))
	}
	if service == nil do return "Windows didn’t let Ice add a service."
	defer CloseServiceHandle(service)
	DESCRIPTION, FAILURE, RESTART :: 1, 2, 1
	description := wide("Shows and controls the programs that go online.")
	ChangeServiceConfig2W(service, DESCRIPTION, &description)
	again := [3]Service_Action{{RESTART, 1_000}, {RESTART, 5_000}, {RESTART, 30_000}}
	failure := Service_Failure{reset = 24 * 60 * 60, count = len(again), actions = raw_data(again[:])}
	ChangeServiceConfig2W(service, FAILURE, &failure)
	return StartServiceW(service, 0, nil) ? "" : "Windows couldn’t start Ice’s service."
}

service_remove_here :: proc() -> (problem: string) {
	ALL :: 0xf003f
	manager := OpenSCManagerW(nil, nil, ALL)
	if manager == nil do return "Windows didn’t let Ice remove its service."
	defer CloseServiceHandle(manager)
	if service := OpenServiceW(manager, wide(NAME), ALL_ACCESS); service != nil {
		stop(service)
		is_deleted := bool(DeleteService(service)) || win.GetLastError() == DELETED_ALREADY
		CloseServiceHandle(service)
		if !is_deleted do return "Windows didn’t let Ice remove its service."
	}
	service_clean()
	for folder in ([2]string{program_folder(), service_folder()}) {
		// The process can be gone from the list a moment before Windows lets go of its file, and nothing says when.
		left: string
		code: win.DWORD
		for _ in 0 ..< 100 {
			if left, code = folder_remove(folder); left == "" do break
			time.sleep(100 * time.Millisecond)
		}
		if left != "" do return fmt.tprintf("Windows didn’t let Ice remove %s (%d).", left, code)
	}
	return ""
}

// What couldn't be removed and what Windows said about it, "" when nothing is left. In the temp allocator.
@(private = "file")
folder_remove :: proc(path: string) -> (left: string, code: win.DWORD) {
	NOT_FOUND, NO_PATH :: 2, 3
	name := win.utf8_to_wstring(path, context.temp_allocator)
	about := win.GetFileAttributesW(name)
	if about == win.INVALID_FILE_ATTRIBUTES {
		code = win.GetLastError()
		return code == NOT_FOUND || code == NO_PATH ? "" : path, code
	}
	if about & win.FILE_ATTRIBUTE_DIRECTORY == 0 {
		if win.DeleteFileW(name) do return
		return path, win.GetLastError()
	}
	// Only the link itself, when it is one: what it leads to isn't Ice's.
	if about & win.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		entry: win.WIN32_FIND_DATAW
		find := win.FindFirstFileW(win.utf8_to_wstring(strings.concatenate({path, `\*`}, context.temp_allocator), context.temp_allocator), &entry)
		if find != win.INVALID_HANDLE_VALUE {
			for {
				file, _ := win.wstring_to_utf8(cstring16(raw_data(entry.cFileName[:])), -1, context.temp_allocator)
				if file != "." && file != ".." do if inner, why := folder_remove(strings.concatenate({path, `\`, file}, context.temp_allocator)); inner != "" do left, code = inner, why
				if !win.FindNextFileW(find, &entry) do break
			}
			win.FindClose(find)
		}
		if left != "" do return
	}
	if win.RemoveDirectoryW(name) do return "", 0
	return path, win.GetLastError()
}

// The filters go with the service, however it ends. Only what tells it about lookups belongs to Windows.
service_clean :: proc() { filter_trace_end_old() }

// ── Running ──

@(private = "file")
running: struct { handle: win.HANDLE, ends: sync.Sema, code: int }

service_expect_end :: proc() {
	// Started by hand, for a test. Windows calls this on a thread of its own.
	win.SetConsoleCtrlHandler(proc "system" (kind: win.DWORD) -> win.BOOL { sync.sema_post(&running.ends); return true }, true)
}

service_wait_for_end :: proc() { sync.sema_wait(&running.ends) }

// Windows starts the service's own procedure on another thread, and this one stays until it is over.
service_run :: proc() -> int {
	table := [2]Service_Table{{wide(NAME), service_begins}, {}}
	if !StartServiceCtrlDispatcherW(raw_data(table[:])) {
		fmt.eprintln("Only Windows starts Ice’s service like this. Turn it on in Ice’s window.")
		return 1
	}
	return running.code
}

@(private = "file")
service_says :: proc "contextless" (state: win.DWORD, code: win.DWORD = 0) {
	OWN_PROCESS, ACCEPT_STOP, ACCEPT_SHUTDOWN, SPECIFIC :: 0x10, 1, 4, 1066
	s := Service_State{kind = OWN_PROCESS, state = state, accepts = state == RUNNING ? ACCEPT_STOP | ACCEPT_SHUTDOWN : 0, exit_code = code != 0 ? SPECIFIC : 0, specific_code = code, wait = 15_000}
	SetServiceStatus(running.handle, &s)
}

@(private = "file")
service_begins :: proc "system" (count: win.DWORD, arguments: ^win.LPWSTR) {
	context = runtime.default_context()
	running.handle = RegisterServiceCtrlHandlerExW(wide(NAME), proc "system" (control, kind: win.DWORD, data, more: rawptr) -> win.DWORD {
		STOP, INTERROGATE, SHUTDOWN, STOP_PENDING, NOT_IMPLEMENTED :: 1, 4, 5, 3, 120
		switch control {
		case STOP, SHUTDOWN:
			service_says(STOP_PENDING)
			sync.sema_post(&running.ends)
		case INTERROGATE:
		case: return NOT_IMPLEMENTED
		}
		return 0
	}, nil)
	service_says(RUNNING)
	owner, err := os.read_entire_file(strings.concatenate({service_folder(), `\owner`}, context.temp_allocator), context.temp_allocator)
	running.code = err != nil ? 1 : service_serve({owner = strings.trim_space(string(owner)), folder = service_folder(), path = cable_path()})
	service_says(STOPPED, win.DWORD(running.code))
}

memory_in_use :: proc() -> u64 {
	counters: win.PROCESS_MEMORY_COUNTERS_EX
	counters.cb = size_of(counters)
	if !win.GetProcessMemoryInfo(win.GetCurrentProcess(), cast(^win.PROCESS_MEMORY_COUNTERS)&counters, size_of(counters)) do return 0
	return u64(counters.PrivateUsage)
}
