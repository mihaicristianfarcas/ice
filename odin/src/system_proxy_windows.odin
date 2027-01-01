package ice

import "base:runtime"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import win "core:sys/windows"

// Tells Windows, for this user only, that programs should ask Ice's script where to go (see `proxy.odin`). Browsers and most
// programs with a window listen to that. Services and many tools don't.
//
// What was set before is written down first, so that it can be put back on quitting. After a crash a second, tiny Ice does that
// (`system_proxy_guard`), and when that is gone as well, the next start. Until then browsers go on without the script, but
// programs that use .NET would find nobody where it sent them.

foreign import wininet "system:wininet.lib"

@(default_calling_convention = "system", private = "file")
foreign wininet {
	InternetSetOptionW :: proc(internet: win.HANDLE, option: win.DWORD, buffer: rawptr, size: win.DWORD) -> win.BOOL ---
	InternetQueryOptionW :: proc(internet: win.HANDLE, option: win.DWORD, buffer: rawptr, size: ^win.DWORD) -> win.BOOL ---
}

@(private = "file")
Option :: struct { kind: win.DWORD, value: struct #raw_union { number: win.DWORD, text: cstring16, time: win.FILETIME } }
@(private = "file")
Option_List :: struct { size: win.DWORD, connection: cstring16, count, error: win.DWORD, options: [^]Option }

@(private = "file")
FLAGS, SCRIPT :: 1, 4 // INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_AUTOCONFIG_URL
@(private = "file")
IS_DIRECT, HAS_PROXY, HAS_SCRIPT :: 1, 2, 4 // PROXY_TYPE_*
@(private = "file")
PER_CONNECTION, CHANGED, REFRESH :: 75, 39, 37 // INTERNET_OPTION_*

@(private = "file")
BEFORE :: "proxy-before"
@(private = "file")
Before :: struct { flags: u32, script, ours: string }

@(private = "file")
settings_read :: proc() -> (flags: u32, script: string, ok: bool) {
	options := [2]Option{{kind = FLAGS}, {kind = SCRIPT}}
	list := Option_List{size = size_of(Option_List), count = len(options), options = raw_data(options[:])}
	size := win.DWORD(size_of(list))
	if !InternetQueryOptionW(nil, PER_CONNECTION, &list, &size) do return
	if text := options[1].value.text; text != nil {
		script, _ = win.wstring_to_utf8(text, -1, context.temp_allocator)
		win.GlobalFree(rawptr(text))
	}
	return u32(options[0].value.number), script, true
}

@(private = "file")
settings_write :: proc(flags: u32, script: string) -> bool {
	options := [2]Option{{kind = FLAGS}, {kind = SCRIPT}}
	options[0].value.number = win.DWORD(flags)
	options[1].value.text = win.utf8_to_wstring(script, context.temp_allocator)
	if script == "" do options[1].value.text = ""
	list := Option_List{size = size_of(Option_List), count = len(options), options = raw_data(options[:])}
	if !InternetSetOptionW(nil, PER_CONNECTION, &list, size_of(list)) do return false
	// Programs that are running read it again.
	InternetSetOptionW(nil, CHANGED, nil, 0)
	InternetSetOptionW(nil, REFRESH, nil, 0)
	return true
}

// `script` is what `proxy_script_address` says. Again after each change of what is read. "" when it worked.
system_proxy_set :: proc(folder, script: string) -> (problem: string) {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = context.allocator == context.temp_allocator)
	flags, was, ok := settings_read()
	if !ok do return "Windows doesn’t tell Ice its proxy settings, so Ice left them alone."
	path := strings.concatenate({folder, "\\", BEFORE}, context.temp_allocator)
	before, is_ours := before_read(path)
	is_ours &&= flags & HAS_SCRIPT != 0 && was == before.ours
	if !is_ours {
		// Going around somebody's proxy could cut the reader off, or lead around what their company wants to see.
		if flags & (HAS_PROXY | HAS_SCRIPT) != 0 do return "This computer already uses a proxy, so Ice can’t read along here."
		before = {flags = flags, script = was}
	}
	before.ours = script
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, before)
	// First on disk. Otherwise a crash in between would leave nobody who knows how it was.
	if !private_file_write(path, bytes[:]) do return "Ice couldn’t write down your proxy settings, so it left them alone."
	if settings_write(before.flags | IS_DIRECT | HAS_SCRIPT, script) {
		if now, text, is_read := settings_read(); is_read && now & HAS_SCRIPT != 0 && text == script do return ""
	}
	system_proxy_restore(folder)
	return "Windows didn’t take the new proxy settings. An administrator may have fixed them."
}

// On quitting, when nothing is read any more, and first thing at each start. Does nothing when there is nothing to put back.
// With `only`, just when that is how the address of the script begins that is set.
system_proxy_restore :: proc(folder: string, only := "") {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = context.allocator == context.temp_allocator)
	path := strings.concatenate({folder, "\\", BEFORE}, context.temp_allocator)
	before, is_there := before_read(path)
	if !is_there || !strings.has_prefix(before.ours, only) do return
	flags, script, ok := settings_read()
	if !ok do return
	// Somebody who has changed it since meant it.
	if script == before.ours && !settings_write(flags & HAS_SCRIPT != 0 ? before.flags : flags, before.script) do return
	private_file_wipe(path)
}

// Starts a program that only waits until this one is gone, however that happens. `script` as in `system_proxy_set`.
system_proxy_guard_start :: proc(folder, script: string) -> (guard: win.HANDLE) {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = context.allocator == context.temp_allocator)
	path, err := os.get_executable_path(context.temp_allocator)
	if err != nil do return nil
	command := fmt.tprintf(`"%s" %s %d "%s" "%s"`, path, GUARD, os.get_pid(), folder, script[:strings.last_index_byte(script, '/') + 1])
	about := win.STARTUPINFOW{cb = size_of(win.STARTUPINFOW)}
	started: win.PROCESS_INFORMATION
	if !win.CreateProcessW(win.utf8_to_wstring(path, context.temp_allocator), win.utf8_to_wstring(command, context.temp_allocator), nil, nil, false, win.CREATE_NO_WINDOW, nil, nil, &about, &started) do return nil
	win.CloseHandle(started.hThread)
	return started.hProcess
}

system_proxy_guard_end :: proc(guard: win.HANDLE) {
	if guard == nil do return
	win.TerminateProcess(guard, 0)
	win.CloseHandle(guard)
}

GUARD :: "guard-proxy"

// What that program does: `guard-proxy PID FOLDER START`.
system_proxy_guard :: proc(args: []string) -> int {
	if len(args) != 3 do return 2
	pid, ok := strconv.parse_uint(args[0], 10)
	if !ok do return 2
	// When it is gone already, there is nothing to wait for.
	if ice := win.OpenProcess(win.SYNCHRONIZE, false, win.DWORD(pid)); ice != nil {
		win.WaitForSingleObject(ice, win.INFINITE)
		win.CloseHandle(ice)
	}
	// An Ice that was opened since has its own script, which has another port, and a guard of its own.
	system_proxy_restore(args[1], args[2])
	return 0
}

@(private = "file")
before_read :: proc(path: string) -> (before: Before, ok: bool) {
	bytes, _, is_read := private_file_read(path, 64 * 1024)
	defer delete(bytes)
	if !is_read || bytes == nil do return
	return wire_take(Before, bytes, context.temp_allocator)
}
