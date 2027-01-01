package ice

import "base:intrinsics"
import "core:os"
import "core:strings"
import "core:sys/darwin"
import NS "core:sys/darwin/Foundation"
import "core:sys/posix"
import "core:time"

// What Ice asks macOS. `nettop` comes with every Mac and tells an ordinary program about all of them, with how much each
// connection moved. That takes a few thousandths of a second.

UNKNOWN_PROGRAM :: "macOS"

NETTOP_LONGEST :: 5 * time.Second // it takes about a hundredth of one
NETTOP_MOST :: 16 * 1024 * 1024

sockets_look :: proc(look: ^Look) -> bool {
	out := nettop_read() or_return
	defer delete(out)
	parse_nettop(string(out[:]), look)
	return true
}

// Starts a program and waits for what it prints, for at most `longest`. `code` is -1 when it didn't end by itself in time.
// The caller frees `out`.
//
// Not with `os.process_exec`, which forks. macOS now and then ended the copy of Ice that a fork makes before it could
// become the other program, about one time in fifty when other threads were busy. A spawn makes no copy.
program_output :: proc(command: []string, longest: time.Duration, bytes_max: int) -> (out: [dynamic]u8, code: int) {
	code = -1
	ends: [2]posix.FD
	if posix.pipe(&ends) != .OK do return
	defer posix.close(ends[0])
	_ = posix.fcntl(ends[0], .SETFD, i32(posix.FD_CLOEXEC))

	actions, attributes: rawptr
	posix_spawn_file_actions_init(&actions)
	defer posix_spawn_file_actions_destroy(&actions)
	posix_spawn_file_actions_addopen(&actions, posix.STDIN_FILENO, "/dev/null", 0, 0)
	posix_spawn_file_actions_adddup2(&actions, ends[1], posix.STDOUT_FILENO)
	posix_spawn_file_actions_addopen(&actions, posix.STDERR_FILENO, "/dev/null", 1, 0)
	posix_spawnattr_init(&attributes)
	defer posix_spawnattr_destroy(&attributes)
	posix_spawnattr_setflags(&attributes, SPAWN_CLOEXEC_DEFAULT)

	words := make([]cstring, len(command) + 1, context.temp_allocator)
	for word, i in command do words[i] = strings.clone_to_cstring(word, context.temp_allocator)
	pid: posix.pid_t
	failed := posix.posix_spawn(&pid, words[0], &actions, &attributes, raw_data(words), posix.environ)
	posix.close(ends[1])
	if failed != .NONE do return

	started := time.tick_now()
	is_whole := false
	for len(out) < bytes_max {
		left := longest - time.tick_since(started)
		ready := posix.pollfd{fd = ends[0], events = {.IN}}
		if left <= 0 || posix.poll(&ready, 1, i32(time.duration_milliseconds(left)) + 1) <= 0 do break
		piece: [16 * 1024]u8 = ---
		n := posix.read(ends[0], raw_data(piece[:]), len(piece))
		if n <= 0 { is_whole = n == 0; break }
		append(&out, ..piece[:n])
	}
	if !is_whole do posix.kill(pid, .SIGKILL)
	status: i32
	if posix.waitpid(pid, &status, {}) == pid && is_whole && posix.WIFEXITED(status) do code = int(posix.WEXITSTATUS(status))
	return
}

@(private = "file")
nettop_read :: proc() -> (out: [dynamic]u8, ok: bool) {
	code: int
	out, code = program_output({"/usr/bin/nettop", "-L", "1", "-n", "-x", "-J", "bytes_in,bytes_out"}, NETTOP_LONGEST, NETTOP_MOST)
	if code == 0 do return out, true
	delete(out)
	return nil, false
}

sockets_see_amounts :: proc() -> bool { return true }

@(private = "file")
KERN_PROCARGS2 :: 49
@(private = "file")
KERN_PROC :: 14

process_facts :: proc(pid: i32, uid: u32, whole: bool) -> (f: Facts) {
	if pid <= 0 do return {is_system = true}
	f.path, f.started_at = process_run(pid)
	f.parent, _ = process_start(pid)
	for start in ([?]string{"/System/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/Library/Apple/"}) do if strings.has_prefix(f.path, start) do f.is_system = true
	// Mail and Safari are apps somebody opens, though they come with the system.
	if strings.has_prefix(f.path, "/System/Applications/") || strings.contains(f.path, "/System/Cryptexes/App/") do f.is_system = false
	if at := strings.index(f.path, ".app/"); at >= 0 && !f.is_system do f.name = file_name(f.path[:at])
	if !whole || f.path == "" do return
	if changed, err := os.modification_time_by_path(f.path); err == nil do f.changed_at = f64(time.to_unix_nanoseconds(changed)) / 1e9
	f.bundle_id = bundle_of(f.path)
	arguments, _ := process_words(pid)
	f.command = strings.join(arguments, " ", context.temp_allocator)
	return
}

// The path in the temp allocator, "" when nothing runs under that number.
process_run :: proc(pid: i32) -> (path: string, started_at: Moment) {
	buffer: [4 * 1024]u8
	n := darwin.proc_pidpath(posix.pid_t(pid), raw_data(buffer[:]), u32(len(buffer)))
	_, started_at = process_start(pid)
	return strings.clone(string(buffer[:max(0, n)]), context.temp_allocator), started_at
}

// Every program's parent and start, also those of other people. The kernel hands out 648 bytes, and these are the places of
// the two in there.
@(private = "file")
process_start :: proc(pid: i32) -> (parent: i32, started_at: Moment) {
	SIZE, PARENT :: 648, 560
	buffer: [SIZE]u8
	size := uint(SIZE)
	what := [4]i32{1, KERN_PROC, 1, pid}
	if darwin.syscall_sysctl(raw_data(what[:]), 4, &buffer, &size, nil, 0) != 0 || size != SIZE do return
	seconds, micros := (cast(^i64)&buffer[0])^, (cast(^i32)&buffer[8])^
	return (cast(^i32)&buffer[PARENT])^, f64(seconds) + f64(micros) / 1e6
}

// How it was started. Another user's program doesn't say.
process_words :: proc(pid: i32) -> (arguments, environment: []string) {
	buffer := make([]u8, 64 * 1024, context.temp_allocator)
	size := uint(len(buffer))
	what := [3]i32{1, KERN_PROCARGS2, pid}
	if darwin.syscall_sysctl(raw_data(what[:]), 3, raw_data(buffer), &size, nil, 0) != 0 || size > uint(len(buffer)) do return
	return procargs_parse(buffer[:size])
}

// ── Icons ──

icon_path :: proc(path: string) -> string {
	at := strings.index(path, ".app/")
	return at < 0 ? "" : path[:at + 4]
}

// Nothing Ice has open is handed on to what it starts.
@(private = "file")
SPAWN_CLOEXEC_DEFAULT :: 0x4000

foreign import libc "system:System"

@(private = "file")
foreign libc {
	posix_spawn_file_actions_init :: proc(actions: ^rawptr) -> i32 ---
	posix_spawn_file_actions_destroy :: proc(actions: ^rawptr) -> i32 ---
	posix_spawn_file_actions_adddup2 :: proc(actions: ^rawptr, from, to: posix.FD) -> i32 ---
	posix_spawn_file_actions_addopen :: proc(actions: ^rawptr, fd: posix.FD, path: cstring, flags: i32, mode: u16) -> i32 ---
	posix_spawnattr_init :: proc(attributes: ^rawptr) -> i32 ---
	posix_spawnattr_destroy :: proc(attributes: ^rawptr) -> i32 ---
	posix_spawnattr_setflags :: proc(attributes: ^rawptr, flags: i16) -> i32 ---
}

foreign import graphics "system:CoreGraphics.framework"
@(require)
foreign import appkit "system:AppKit.framework"

@(private = "file")
CG_Rect :: struct { x, y, w, h: f64 }

@(default_calling_convention = "c", private = "file")
foreign graphics {
	CGColorSpaceCreateDeviceRGB :: proc() -> rawptr ---
	CGColorSpaceRelease :: proc(space: rawptr) ---
	CGBitmapContextCreate :: proc(data: rawptr, w, h, bits, stride: uint, space: rawptr, info: u32) -> rawptr ---
	CGContextDrawImage :: proc(ctx: rawptr, rect: CG_Rect, image: rawptr) ---
	CGContextRelease :: proc(ctx: rawptr) ---
}

@(private = "file", objc_class = "NSWorkspace")
Workspace :: struct { using _: intrinsics.objc_object }

icon_load :: proc(path: string) -> ^Icon {
	NS.scoped_autoreleasepool()
	workspace := intrinsics.objc_send(rawptr, Workspace, "sharedWorkspace")
	text := NS.String.alloc()->initWithOdinString(path)
	defer text->release()
	image := intrinsics.objc_send(rawptr, cast(^NS.Object)workspace, "iconForFile:", text)
	if image == nil do return nil
	N :: ICON_PIXELS
	rect := CG_Rect{0, 0, N, N}
	picture := intrinsics.objc_send(rawptr, cast(^NS.Object)image, "CGImageForProposedRect:context:hints:", &rect, rawptr(nil), rawptr(nil))
	if picture == nil do return nil
	pixels := make([]u8, N * N * 4, context.temp_allocator)
	space := CGColorSpaceCreateDeviceRGB()
	defer CGColorSpaceRelease(space)
	ctx := CGBitmapContextCreate(raw_data(pixels), N, N, 8, N * 4, space, 1) // alpha last, premultiplied
	if ctx == nil do return nil
	defer CGContextRelease(ctx)
	CGContextDrawImage(ctx, {0, 0, N, N}, picture)
	return icon_make(pixels, N, true)
}

// ── The window ──

// The page goes on under the title bar, as in the Swift app. SDL has no word for that.
window_dress :: proc(window: rawptr) {
	w := cast(^NS.Object)window
	if w == nil do return
	FULL_SIZE_CONTENT :: 1 << 15
	style := intrinsics.objc_send(uint, w, "styleMask")
	intrinsics.objc_send(nil, w, "setStyleMask:", style | FULL_SIZE_CONTENT)
	intrinsics.objc_send(nil, w, "setTitlebarAppearsTransparent:", NS.BOOL(true))
	intrinsics.objc_send(nil, w, "setTitleVisibility:", int(1))
}

prefers_less_motion :: proc() -> bool {
	workspace := intrinsics.objc_send(rawptr, Workspace, "sharedWorkspace")
	return bool(intrinsics.objc_send(NS.BOOL, cast(^NS.Object)workspace, "accessibilityDisplayShouldReduceMotion"))
}
