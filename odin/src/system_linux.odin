package ice

import "base:runtime"
import "core:encoding/endian"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:time"
import stbi "vendor:stb/image"

// What Ice asks Linux: the kernel's own list of sockets (sock_diag, what `ss` reads), and /proc for who owns them. An
// ordinary user sees every connection, but only the programs that are their own.

UNKNOWN_PROGRAM :: "Other users’ programs"

@(private = "file")
SOCK_DIAG_BY_FAMILY :: 20
@(private = "file")
NLM_REQUEST_DUMP :: 0x301

sockets_look :: proc(look: ^Look) -> bool {
	any_fine := sockets_list(look)
	owners_look_up(look)
	return any_fine
}

// Without the programs, which take far longer to find.
sockets_list :: proc(look: ^Look) -> (any_fine: bool) {
	for transport in Transport do for family in ([2]u8{2, 10}) do if diag_ask(look, family, transport) do any_fine = true
	return
}

sockets_see_amounts :: proc() -> bool { return true }

@(private = "file")
diag_ask :: proc(look: ^Look, family: u8, transport: Transport) -> bool {
	fd, err := linux.socket(.NETLINK, .DGRAM, {.CLOEXEC}, linux.Protocol(4)) // NETLINK_SOCK_DIAG
	if err != .NONE do return false
	defer linux.close(fd)
	// A kernel that doesn't answer must not hold the thread.
	wait := linux.Time_Val{seconds = 2}
	_ = linux.setsockopt(fd, linux.SOL_SOCKET, linux.Socket_Option.RCVTIMEO, &wait)
	request: [16 + 56]u8
	endian.unchecked_put_u32le(request[0:], len(request))
	endian.unchecked_put_u16le(request[4:], SOCK_DIAG_BY_FAMILY)
	endian.unchecked_put_u16le(request[6:], NLM_REQUEST_DUMP)
	endian.unchecked_put_u32le(request[8:], 1)
	request[16], request[17] = family, transport == .TCP ? 6 : 17
	request[18] = 1 << (2 - 1) // with tcp_info
	// Open ones, those on their way, and listeners. Not the ones that only wait to be forgotten (TIME_WAIT, CLOSE).
	endian.unchecked_put_u32le(request[20:], transport == .TCP ? 0xffff_ffff & ~u32(1 << 6 | 1 << 7) : 0xffff_ffff)
	if _, sent := linux.send(fd, request[:], {}); sent != .NONE do return false
	buffer := make([]u8, 64 * 1024, context.temp_allocator)
	for {
		n, got := linux.recv(fd, buffer, {})
		if got == .EINTR do continue
		if got != .NONE || n <= 0 do return false
		is_done, is_refused := parse_diag(buffer[:n], transport, look)
		if is_done do return !is_refused
	}
}

// Which program has which socket is only written down the other way round: every program lists its files. That is a lot of
// reading, so it is only done when a socket shows up that nobody knows, and twice at most for the same one.
@(private = "file")
Owner_Known :: struct { pid: i32, tries, look: int }

@(private = "file")
owners_look_up :: proc(look: ^Look) {
	@(static) known: map[u64]Owner_Known
	@(static) turn: int
	// Whoever reads along or records packets also asks, each from a thread of its own.
	@(static) mutex: sync.Mutex
	sync.guard(&mutex)
	if known == nil do known = make(map[u64]Owner_Known, runtime.heap_allocator())
	turn += 1
	is_missing := false
	for s in look.seen {
		o := known[s.inode]
		o.look = turn
		if s.inode != 0 && o.pid == 0 && o.tries < 2 { o.tries += 1; is_missing = true }
		known[s.inode] = o
	}
	if is_missing {
		if processes, err := os.read_all_directory_by_path("/proc", context.temp_allocator); err == nil do for process in processes {
			pid, is_number := strconv.parse_int(process.name, 10)
			if !is_number do continue
			walk := Socket_Walk{pid = i32(pid)}
			defer socket_walk_end(&walk)
			for inode in socket_walk_next(&walk) do if o, is_wanted := &known[inode]; is_wanted do o.pid = i32(pid)
		}
	}
	for &s in look.seen do s.pid = known[s.inode].pid
	gone := make([dynamic]u64, context.temp_allocator)
	for inode, o in known do if o.look != turn do append(&gone, inode)
	for inode in gone do delete_key(&known, inode)
}

// The sockets among the open files of one program.
Socket_Walk :: struct { pid: i32, fd: linux.Fd, is_open, is_over: bool, entries: [8 * 1024]u8, size, offset: int }

socket_walk_next :: proc(w: ^Socket_Walk) -> (inode: u64, ok: bool) {
	if !w.is_open && !w.is_over {
		text: [32]u8
		fd, err := linux.open(strings.clone_to_cstring(fmt.bprintf(text[:], "/proc/%d/fd", w.pid), context.temp_allocator), {.DIRECTORY, .CLOEXEC})
		w.fd, w.is_open, w.is_over = fd, err == .NONE, err != .NONE
	}
	for !w.is_over {
		for entry in linux.dirent_iterate_buf(w.entries[:w.size], &w.offset) {
			target: [64]u8
			// The name ends with a zero where it is.
			length := linux.readlinkat(w.fd, cstring(raw_data(linux.dirent_name(entry))), target[:]) or_continue
			link := string(target[:length])
			if !strings.has_prefix(link, "socket:[") do continue
			return strconv.parse_u64(strings.trim_suffix(link[8:], "]"), 10) or_continue, true
		}
		n, err := linux.getdents(w.fd, w.entries[:])
		w.size, w.offset = max(0, n), 0
		if err != .NONE || n <= 0 do w.is_over = true
	}
	return
}

socket_walk_end :: proc(w: ^Socket_Walk) { if w.is_open do linux.close(w.fd) }

process_facts :: proc(pid: i32, uid: u32, whole: bool) -> (f: Facts) {
	// Somebody else's: only the kernel knows more.
	if pid <= 0 do return {is_system = true}
	folder := fmt.tprintf("/proc/%d/", pid)
	f.path, f.started_at = process_run(pid)
	if status, read := os.read_entire_file(strings.concatenate({folder, "status"}, context.temp_allocator), context.temp_allocator); read == nil {
		rest := string(status)
		for line in strings.split_lines_iterator(&rest) {
			if strings.has_prefix(line, "Name:") && f.path == "" do f.name = strings.trim_space(line[5:])
			if strings.has_prefix(line, "PPid:") {
				parent, _ := strconv.parse_int(strings.trim_space(line[5:]), 10)
				f.parent = i32(parent)
			}
		}
	}
	for start in ([?]string{"/usr/lib/systemd/", "/lib/systemd/", "/usr/sbin/", "/sbin/", "/usr/libexec/"}) do if strings.has_prefix(f.path, start) do f.is_system = true
	if entry := desktop_entry(f.path); entry.name != "" do f.name = entry.name
	if !whole do return
	if command, read := os.read_entire_file(strings.concatenate({folder, "cmdline"}, context.temp_allocator), context.temp_allocator); read == nil {
		for &c in command do if c == 0 do c = ' '
		f.command = strings.trim_space(string(command))
	}
	if changed, read := os.modification_time_by_path(f.path); read == nil do f.changed_at = f64(time.to_unix_nanoseconds(changed)) / 1e9
	return
}

// The path in the temp allocator, "" when nothing runs under that number or somebody else's program does.
process_run :: proc(pid: i32) -> (path: string, started_at: Moment) {
	buffer: [4 * 1024]u8
	n, err := linux.readlink(strings.clone_to_cstring(fmt.tprintf("/proc/%d/exe", pid), context.temp_allocator), buffer[:])
	if err == .NONE do path = strings.clone(strings.trim_suffix(string(buffer[:n]), " (deleted)"), context.temp_allocator)
	return path, process_start(pid)
}

// The kernel counts in hundredths of a second since this computer started, and says separately when that was.
@(private = "file")
process_start :: proc(pid: i32) -> Moment {
	stat, err := os.read_entire_file(fmt.tprintf("/proc/%d/stat", pid), context.temp_allocator)
	if err != nil do return 0
	// The name comes second, in parentheses, and can have spaces and parentheses of its own.
	text := string(stat)
	fields := strings.fields(text[strings.last_index_byte(text, ')') + 1:], context.temp_allocator)
	if len(fields) < 20 do return 0
	ticks, _ := strconv.parse_u64(fields[19], 10)
	return computer_started() + f64(ticks) / 100
}

@(private = "file")
computer_started :: proc() -> Moment {
	// Kept from the first time: the kernel's answer moves with the clock, and one program must not get two beginnings.
	@(static) at: u64
	if known := sync.atomic_load(&at); known != 0 do return f64(known)
	text, err := os.read_entire_file("/proc/stat", context.temp_allocator)
	if err != nil do return 0
	rest := string(text)
	for line in strings.split_lines_iterator(&rest) do if strings.has_prefix(line, "btime ") {
		seconds, _ := strconv.parse_u64(strings.trim_space(line[6:]), 10)
		sync.atomic_store(&at, seconds)
		return f64(seconds)
	}
	return 0
}

// ── Icons ──

@(private = "file")
Desktop_Entry :: struct { name, icon: string }

// Apps say their name and icon in small files (freedesktop.org). They are read once, by whichever thread asks first, and
// found by the program's name.
@(private = "file")
desktop_entries: map[string]Desktop_Entry

@(private = "file")
desktop_entries_read :: proc() {
	entries := make(map[string]Desktop_Entry, runtime.heap_allocator())
	home := os.get_env("HOME", context.temp_allocator)
	context.allocator = runtime.heap_allocator()
	for folder in ([?]string{strings.concatenate({home, "/.local/share/applications"}, context.temp_allocator), "/usr/share/applications", "/usr/local/share/applications", "/var/lib/flatpak/exports/share/applications", "/var/lib/snapd/desktop/applications"}) {
		files, err := os.read_all_directory_by_path(folder, context.temp_allocator)
		if err != nil do continue
		for file in files {
			if !strings.has_suffix(file.name, ".desktop") || len(entries) >= 2_000 do continue
			text, read := os.read_entire_file(file.fullpath, context.temp_allocator)
			if read != nil do continue
			program, e := parse_desktop_entry(string(text))
			if program != "" && e.name != "" && program not_in entries do entries[strings.clone(program)] = {strings.clone(e.name), strings.clone(e.icon)}
		}
	}
	desktop_entries = entries
}

@(private = "file")
desktop_entry :: proc(path: string) -> Desktop_Entry {
	@(static) once: sync.Once
	sync.once_do(&once, desktop_entries_read)
	entries := desktop_entries
	name := file_name(path)
	if e, ok := entries[name]; ok do return e
	// "firefox-bin" and "chrome" are started through a script that has the name.
	return entries[strings.trim_suffix(strings.trim_suffix(name, "-bin"), ".bin")]
}

@(private = "file")
parse_desktop_entry :: proc(text: string) -> (program: string, e: Desktop_Entry) {
	rest := text
	is_main := false
	for line in strings.split_lines_iterator(&rest) {
		if strings.has_prefix(line, "[") { is_main = line == "[Desktop Entry]"; continue }
		if !is_main do continue
		if strings.has_prefix(line, "Name=") do e.name = line[5:]
		if strings.has_prefix(line, "Icon=") do e.icon = line[5:]
		if strings.has_prefix(line, "NoDisplay=true") do return "", {}
		if strings.has_prefix(line, "Exec=") && program == "" {
			for word in strings.fields(line[5:], context.temp_allocator) {
				if word == "env" || strings.contains(word, "=") do continue
				program = file_name(strings.trim(word, "\""))
				break
			}
			// These start something else, so their own name would catch every other program they start.
			switch program {
			case "sh", "bash", "flatpak", "snap", "python", "python3", "gjs", "java", "electron", "wine": program = ""
			}
		}
	}
	return
}

icon_path :: proc(path: string) -> string { return desktop_entry(path).icon != "" ? path : "" }

icon_load :: proc(path: string) -> ^Icon {
	icon := desktop_entry(path).icon
	if strings.has_prefix(icon, "/") do return icon_file(icon)
	home := os.get_env("HOME", context.temp_allocator)
	for root in ([?]string{strings.concatenate({home, "/.local/share/icons/hicolor"}, context.temp_allocator), "/usr/share/icons/hicolor", "/var/lib/flatpak/exports/share/icons/hicolor"}) {
		for size in ([?]string{"128x128", "96x96", "256x256", "64x64", "48x48", "512x512"}) {
			if found := icon_file(fmt.tprintf("%s/%s/apps/%s.png", root, size, icon)); found != nil do return found
		}
	}
	return icon_file(fmt.tprintf("/usr/share/pixmaps/%s.png", icon))
}

@(private = "file")
icon_file :: proc(path: string) -> ^Icon {
	if !strings.has_suffix(path, ".png") do return nil
	bytes, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil || len(bytes) > 4 * 1024 * 1024 do return nil
	w, h, channels: i32
	if stbi.info_from_memory(raw_data(bytes), i32(len(bytes)), &w, &h, &channels) == 0 || w != h || w > 1_024 do return nil
	pixels := stbi.load_from_memory(raw_data(bytes), i32(len(bytes)), &w, &h, &channels, 4)
	if pixels == nil do return nil
	defer stbi.image_free(pixels)
	return icon_make(pixels[:w * h * 4], int(w), false)
}

window_dress :: proc(window: rawptr) {}

// GNOME and most others keep it in dconf, which only their own tools read. `gsettings` is asked once, when Ice opens.
prefers_less_motion :: proc() -> bool {
	state, out, err_text, err := os.process_exec({command = {"gsettings", "get", "org.gnome.desktop.interface", "enable-animations"}}, context.temp_allocator)
	_ = err_text
	return err == nil && state.success && strings.trim_space(string(out)) == "false"
}
