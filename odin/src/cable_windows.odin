package ice

import "core:fmt"
import "core:strings"
import "core:sync"
import win "core:sys/windows"

// The cable on Windows: a named pipe. Its list of permissions has the account of the reader who installed the service and
// the system itself, so Windows turns everybody else away before the service hears of them. The window asks who the pipe
// belongs to: a program that isn't the system can't make one that says so.

foreign import cable_advapi "system:Advapi32.lib"

@(default_calling_convention = "system", private = "file")
foreign cable_advapi {
	ConvertStringSecurityDescriptorToSecurityDescriptorW :: proc(text: win.LPCWSTR, revision: win.DWORD, descriptor: ^win.PSECURITY_DESCRIPTOR, size: ^win.DWORD) -> win.BOOL ---
	GetSecurityInfo :: proc(handle: win.HANDLE, kind: i32, what: win.DWORD, owner, group: ^rawptr, dacl, sacl: ^rawptr, descriptor: ^rawptr) -> win.DWORD ---
}

Cable_Socket :: struct { pipe, ends, reads, writes: win.HANDLE } // the pipe and three events
Cable_Listener :: struct { path: string, rules: win.PSECURITY_DESCRIPTOR, ends, next: win.HANDLE }

SERVICE_USER :: "S-1-5-18" // the system itself

cable_path :: proc() -> string { return `\\.\pipe\ice-odin` }

@(private = "file")
SDDL_REVISION :: 1
@(private = "file")
PIPE_BUFFER :: 256 * 1024

@(private = "file")
pipe_make :: proc(l: ^Cable_Listener, is_first: bool) -> win.HANDLE {
	attributes := win.SECURITY_ATTRIBUTES{nLength = size_of(win.SECURITY_ATTRIBUTES), lpSecurityDescriptor = l.rules}
	mode := win.PIPE_ACCESS_DUPLEX | win.FILE_FLAG_OVERLAPPED
	// Fails when somebody else has one with this name already, who could then listen in.
	if is_first do mode |= win.FILE_FLAG_FIRST_PIPE_INSTANCE
	return win.CreateNamedPipeW(win.utf8_to_wstring(l.path, context.temp_allocator), mode, win.PIPE_WAIT | win.PIPE_REJECT_REMOTE_CLIENTS, 16, PIPE_BUFFER, PIPE_BUFFER, 0, &attributes)
}

cable_listen :: proc(path: string, owner: string) -> (l: Cable_Listener, problem: string) {
	PROBLEM :: "Ice’s service couldn’t open its pipe."
	me := user_id()
	for c in owner do if c != 'S' && c != '-' && !(c >= '0' && c <= '9') do return {}, PROBLEM // it becomes part of the rules
	rules := fmt.tprintf("O:%sD:P(A;;GA;;;%s)(A;;GRGW;;;%s)", me, me, owner)
	if !ConvertStringSecurityDescriptorToSecurityDescriptorW(win.utf8_to_wstring(rules, context.temp_allocator), SDDL_REVISION, &l.rules, nil) do return {}, PROBLEM
	l.path = strings.clone(path)
	l.ends = win.CreateEventW(nil, true, false, nil)
	l.next = pipe_make(&l, true)
	if l.next == win.INVALID_HANDLE_VALUE { cable_listener_free(&l); return {}, PROBLEM }
	return l, ""
}

// Waits for the next one that may talk to the service. `ok` is false when the listening has ended.
cable_accept :: proc(l: ^Cable_Listener, owner: string) -> (s: Cable_Socket, ok: bool) {
	comes := win.CreateEventW(nil, true, false, nil)
	defer win.CloseHandle(comes)
	for {
		if l.next == win.INVALID_HANDLE_VALUE do l.next = pipe_make(l, false)
		if l.next == win.INVALID_HANDLE_VALUE {
			// All sixteen are taken. There is nothing that says when one is free, so this looks again.
			if win.WaitForSingleObject(l.ends, 200) == win.WAIT_OBJECT_0 do return
			continue
		}
		waits := win.OVERLAPPED{hEvent = comes}
		win.ResetEvent(comes)
		is_there := bool(win.ConnectNamedPipe(l.next, &waits))
		if !is_there do switch win.GetLastError() {
		// Somebody who came and has already gone again was here too. A second Ice only knocks and ends.
		case win.ERROR_PIPE_CONNECTED, win.ERROR_NO_DATA: is_there = true
		case win.ERROR_IO_PENDING:
			both := [2]win.HANDLE{comes, l.ends}
			got := win.WaitForMultipleObjects(2, raw_data(both[:]), false, win.INFINITE)
			moved: win.DWORD
			if got != win.WAIT_OBJECT_0 {
				win.CancelIoEx(l.next, &waits)
				win.GetOverlappedResult(l.next, &waits, &moved, true)
				return
			}
			is_there = bool(win.GetOverlappedResult(l.next, &waits, &moved, true))
		}
		pipe := l.next
		l.next = win.INVALID_HANDLE_VALUE
		if !is_there { win.CloseHandle(pipe); continue }
		pid: win.DWORD
		if GetNamedPipeClientProcessId(pipe, &pid) do sync.atomic_store(&client, pid)
		return cable_socket_make(pipe), true
	}
}

foreign import cable_kernel "system:kernel32.lib"
@(default_calling_convention = "system", private = "file")
foreign cable_kernel { GetNamedPipeClientProcessId :: proc(pipe: win.HANDLE, pid: ^win.DWORD) -> win.BOOL --- }

@(private = "file")
client: win.DWORD // atomic

// The program that came last, "" when it has gone. In the temp allocator.
cable_client_path :: proc() -> string {
	path, _ := process_run(i32(sync.atomic_load(&client)))
	return path
}

cable_listener_end :: proc(l: ^Cable_Listener) { win.SetEvent(l.ends) }

cable_listener_free :: proc(l: ^Cable_Listener) {
	if l.next != nil && l.next != win.INVALID_HANDLE_VALUE do win.CloseHandle(l.next)
	win.CloseHandle(l.ends)
	win.LocalFree(l.rules)
	delete(l.path)
	l^ = {}
}

@(private = "file")
cable_socket_make :: proc(pipe: win.HANDLE) -> Cable_Socket {
	return {pipe, win.CreateEventW(nil, true, false, nil), win.CreateEventW(nil, true, false, nil), win.CreateEventW(nil, true, false, nil)}
}

// `user` is who the service has to be.
cable_connect :: proc(path: string, user: string = SERVICE_USER) -> (s: Cable_Socket, ok: bool) {
	name := win.utf8_to_wstring(path, context.temp_allocator)
	SECURITY_IDENTIFICATION :: 0x00010000 // whoever is at the other end may see who this is, and not act as them
	pipe := win.CreateFileW(name, win.GENERIC_READ | win.GENERIC_WRITE, 0, nil, win.OPEN_EXISTING, win.FILE_FLAG_OVERLAPPED | win.SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nil)
	if pipe == win.INVALID_HANDLE_VALUE do return
	owner, descriptor: rawptr
	KERNEL_OBJECT, OWNER :: 6, 1
	if GetSecurityInfo(pipe, KERNEL_OBJECT, OWNER, &owner, nil, nil, nil, &descriptor) == 0 {
		defer win.LocalFree(descriptor)
		if sid_text(owner) == user do return cable_socket_make(pipe), true
	}
	win.CloseHandle(pipe)
	return
}

cable_socket_read :: proc(s: ^Cable_Socket, to: []u8) -> int {
	waits := win.OVERLAPPED{hEvent = s.reads}
	win.ResetEvent(s.reads)
	started := bool(win.ReadFile(s.pipe, raw_data(to), win.DWORD(min(len(to), 1 << 30)), nil, &waits))
	return cable_socket_wait(s, &waits, started)
}

cable_socket_write :: proc(s: ^Cable_Socket, bytes: []u8) -> int {
	waits := win.OVERLAPPED{hEvent = s.writes}
	win.ResetEvent(s.writes)
	started := bool(win.WriteFile(s.pipe, raw_data(bytes), win.DWORD(min(len(bytes), 1 << 30)), nil, &waits))
	return cable_socket_wait(s, &waits, started)
}

@(private = "file")
cable_socket_wait :: proc(s: ^Cable_Socket, waits: ^win.OVERLAPPED, started: bool) -> int {
	moved: win.DWORD
	if !started {
		if win.GetLastError() != win.ERROR_IO_PENDING do return -1
		both := [2]win.HANDLE{waits.hEvent, s.ends}
		// The buffer belongs to Windows until this has ended one way or the other.
		if win.WaitForMultipleObjects(2, raw_data(both[:]), false, win.INFINITE) != win.WAIT_OBJECT_0 do win.CancelIoEx(s.pipe, waits)
	}
	if !win.GetOverlappedResult(s.pipe, waits, &moved, true) do return -1
	return int(moved)
}

cable_socket_end :: proc(s: ^Cable_Socket) { win.SetEvent(s.ends) }

cable_socket_free :: proc(s: ^Cable_Socket) {
	for h in ([?]win.HANDLE{s.pipe, s.ends, s.reads, s.writes}) do win.CloseHandle(h)
	s^ = {}
}

foreign import cable_user "system:User32.lib"

@(default_calling_convention = "system", private = "file")
foreign cable_user { AllowSetForegroundWindow :: proc(process: win.DWORD) -> win.BOOL --- }

// Windows only lets a window come forward when the program that the reader started last allows it.
door_step_aside :: proc() { AllowSetForegroundWindow(max(win.DWORD)) }

@(private = "file")
sid_text :: proc(sid: rawptr) -> string {
	name: win.LPCWSTR
	if sid == nil || !win.ConvertSidToStringSidW(cast(^win.SID)sid, &name) do return ""
	defer win.LocalFree(rawptr(name))
	text, _ := win.wstring_to_utf8(win.wstring(name), -1, context.temp_allocator)
	return text
}

// Whoever runs this, as the service knows them.
user_id :: proc() -> string {
	token: win.HANDLE
	if !win.OpenProcessToken(win.GetCurrentProcess(), win.TOKEN_QUERY, &token) do return ""
	defer win.CloseHandle(token)
	room: [256]u8 = ---
	size: win.DWORD
	if !win.GetTokenInformation(token, .TokenUser, &room, len(room), &size) do return ""
	return sid_text((^win.TOKEN_USER)(&room).User.Sid)
}

user_is_admin :: proc() -> bool {
	token: win.HANDLE
	if !win.OpenProcessToken(win.GetCurrentProcess(), win.TOKEN_QUERY, &token) do return false
	defer win.CloseHandle(token)
	is_elevated, size: win.DWORD
	return bool(win.GetTokenInformation(token, .TokenElevation, &is_elevated, size_of(is_elevated), &size)) && is_elevated != 0
}

// Only the system and administrators get in, whatever the folder above allows.
service_folder_make :: proc(path: string) -> bool {
	win.CreateDirectoryW(win.utf8_to_wstring(path, context.temp_allocator), nil)
	rules := user_id() == SERVICE_USER || user_is_admin() ? "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)" : fmt.tprintf("D:P(A;OICI;FA;;;%s)", user_id())
	descriptor: win.PSECURITY_DESCRIPTOR
	if !ConvertStringSecurityDescriptorToSecurityDescriptorW(win.utf8_to_wstring(rules, context.temp_allocator), SDDL_REVISION, &descriptor, nil) do return false
	defer win.LocalFree(descriptor)
	DACL, PROTECTED :: 0x4, 0x80000000
	return bool(SetFileSecurityW(win.utf8_to_wstring(path, context.temp_allocator), DACL | PROTECTED, descriptor))
}

@(default_calling_convention = "system", private = "file")
foreign cable_advapi {
	SetFileSecurityW :: proc(path: win.LPCWSTR, parts: win.DWORD, descriptor: win.PSECURITY_DESCRIPTOR) -> win.BOOL ---
}
