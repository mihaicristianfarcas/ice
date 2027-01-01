package ice

import "core:mem"
import "core:strings"
import "core:sync"
import win "core:sys/windows"

// What Ice asks Windows: the table of TCP connections with the program each one belongs to. UDP only has the near end
// there, so QUIC, which many browsers use, doesn't show. How much a connection moved is only counted for administrators.

UNKNOWN_PROGRAM :: "Windows"

foreign import iphlpapi "system:iphlpapi.lib"

@(private = "file")
Estats_Id :: enum i32 { Data = 1 }

@(default_calling_convention = "system", private = "file")
foreign iphlpapi {
	GetExtendedTcpTable :: proc(table: rawptr, size: ^u32, sorted: win.BOOL, family: u32, class: i32, reserved: u32) -> u32 ---
	SetPerTcpConnectionEStats :: proc(row: rawptr, kind: Estats_Id, rw: rawptr, version, size, offset: u32) -> u32 ---
	GetPerTcpConnectionEStats :: proc(row: rawptr, kind: Estats_Id, rw: rawptr, rw_version, rw_size: u32, ros: rawptr, ros_version, ros_size: u32, rod: rawptr, rod_version, rod_size: u32) -> u32 ---
	SetPerTcp6ConnectionEStats :: proc(row: rawptr, kind: Estats_Id, rw: rawptr, version, size, offset: u32) -> u32 ---
	GetPerTcp6ConnectionEStats :: proc(row: rawptr, kind: Estats_Id, rw: rawptr, rw_version, rw_size: u32, ros: rawptr, ros_version, ros_size: u32, rod: rawptr, rod_version, rod_size: u32) -> u32 ---
}

@(private = "file")
Row4 :: struct { state, local, local_port, remote, remote_port, pid: u32 }
@(private = "file")
Row6 :: struct {
	local:                                             [16]u8,
	local_scope, local_port:                           u32,
	remote:                                            [16]u8,
	remote_scope, remote_port, state, pid:             u32,
}
// The same connection the way the counting functions want it.
@(private = "file")
Count_Row6 :: struct {
	state:                     u32,
	local:                     [16]u8,
	local_scope, local_port:   u32,
	remote:                    [16]u8,
	remote_scope, remote_port: u32,
}
@(private = "file")
Counted :: struct { out, out_packets, inn, in_packets: u64, rest: [8]u64 }
#assert(size_of(Counted) == 96)

@(private = "file")
STATE_LISTEN :: 2
@(private = "file")
STATE_TIME_WAIT :: 11
@(private = "file")
STATE_CLOSED :: 1

@(private = "file")
port_of :: proc(v: u32) -> u16 { return u16(v & 0xff) << 8 | u16(v >> 8 & 0xff) }

@(private = "file")
table_read :: proc(family: u32) -> (table: []u8, ok: bool) {
	size: u32 = 64 * 1024
	for _ in 0 ..< 4 { // it can grow between two calls
		table = make([]u8, int(size), context.temp_allocator)
		switch GetExtendedTcpTable(raw_data(table), &size, false, family, 5, 0) { // 5: all of them, with their programs
		case 0: return table, true
		case 122: size += 16 * 1024 // too small
		case: return
		}
	}
	return
}

@(private = "file")
sees_amounts := false

sockets_see_amounts :: proc() -> bool { return sees_amounts }

sockets_look :: proc(look: ^Look) -> bool {
	any_fine := false
	if table, ok := table_read(2); ok {
		any_fine = true
		n := int((cast(^u32)raw_data(table))^)
		rows := mem.slice_ptr(cast(^Row4)&table[4], min(n, (len(table) - 4) / size_of(Row4)))
		for &row in rows {
			local_port := port_of(row.local_port)
			if row.state == STATE_LISTEN { look.listening[{local_port, .TCP}] = true; continue }
			if row.state == STATE_TIME_WAIT || row.state == STATE_CLOSED do continue
			a, b := transmute([4]u8)row.local, transmute([4]u8)row.remote
			s := Seen{pid = i32(row.pid), transport = .TCP, local_port = local_port, remote_port = port_of(row.remote_port), local = address_v4(a[0], a[1], a[2], a[3]), remote = address_v4(b[0], b[1], b[2], b[3])}
			if !address_is_loopback(s.remote) do count(&s, &row, SetPerTcpConnectionEStats, GetPerTcpConnectionEStats)
			look_add(look, s)
		}
	}
	if table, ok := table_read(23); ok {
		any_fine = true
		n := int((cast(^u32)raw_data(table))^)
		rows := mem.slice_ptr(cast(^Row6)&table[4], min(n, (len(table) - 4) / size_of(Row6)))
		for &row in rows {
			local_port := port_of(row.local_port)
			if row.state == STATE_LISTEN { look.listening[{local_port, .TCP}] = true; continue }
			if row.state == STATE_TIME_WAIT || row.state == STATE_CLOSED do continue
			s := Seen{pid = i32(row.pid), transport = .TCP, local_port = local_port, remote_port = port_of(row.remote_port), local = address_v6(row.local), remote = address_v6(row.remote)}
			key := Count_Row6{row.state, row.local, row.local_scope, row.local_port, row.remote, row.remote_scope, row.remote_port}
			if !address_is_loopback(s.remote) do count(&s, &key, SetPerTcp6ConnectionEStats, GetPerTcp6ConnectionEStats)
			look_add(look, s)
		}
	}
	return any_fine
}

@(private = "file")
Set_Counting :: #type proc "system" (row: rawptr, kind: Estats_Id, rw: rawptr, version, size, offset: u32) -> u32
@(private = "file")
Get_Counted :: #type proc "system" (row: rawptr, kind: Estats_Id, rw: rawptr, rw_version, rw_size: u32, ros: rawptr, ros_version, ros_size: u32, rod: rawptr, rod_version, rod_size: u32) -> u32

// One TCP connection as Windows names it.
Tcp_Row :: struct {
	local, remote:             Address,
	local_scope, remote_scope: u32,
	local_port, remote_port:   u16,
	pid:                       i32,
}

// Every TCP connection that goes on right now, in the temp allocator. Much quicker than `sockets_look`, because nothing is counted.
tcp_rows :: proc() -> []Tcp_Row {
	rows := make([dynamic]Tcp_Row, context.temp_allocator)
	for family in ([2]u32{2, 23}) {
		table := table_read(family) or_continue
		n := int((cast(^u32)raw_data(table))^)
		if family == 2 {
			for r in mem.slice_ptr(cast(^Row4)&table[4], min(n, (len(table) - 4) / size_of(Row4))) {
				if r.state == STATE_LISTEN || r.state == STATE_TIME_WAIT || r.state == STATE_CLOSED do continue
				a, b := transmute([4]u8)r.local, transmute([4]u8)r.remote
				append(&rows, Tcp_Row{address_v4(a[0], a[1], a[2], a[3]), address_v4(b[0], b[1], b[2], b[3]), 0, 0, port_of(r.local_port), port_of(r.remote_port), i32(r.pid)})
			}
			continue
		}
		for r in mem.slice_ptr(cast(^Row6)&table[4], min(n, (len(table) - 4) / size_of(Row6))) {
			if r.state == STATE_LISTEN || r.state == STATE_TIME_WAIT || r.state == STATE_CLOSED do continue
			append(&rows, Tcp_Row{address_v6(r.local), address_v6(r.remote), r.local_scope, r.remote_scope, port_of(r.local_port), port_of(r.remote_port), i32(r.pid)})
		}
	}
	return rows[:]
}

// Windows counts from the moment it is asked to. It stops when the connection does.
@(private = "file")
count :: proc(s: ^Seen, row: rawptr, set: Set_Counting, get: Get_Counted) {
	if !is_administrator() do return
	is_on: u8
	counted: Counted
	if get(row, .Data, &is_on, 0, 1, nil, 0, 0, &counted, 0, size_of(counted)) != 0 do return
	if is_on == 0 {
		is_on = 1
		if set(row, .Data, &is_on, 0, 1, 0) != 0 do return
	} else {
		s.out, s.inn = counted.out, counted.inn
	}
	s.is_counted = true
	sees_amounts = true
}

@(private = "file")
is_administrator :: proc() -> bool {
	@(static) known: u32 // 0: nobody asked yet, 1: no, 2: yes
	if k := sync.atomic_load(&known); k != 0 do return k == 2
	token: win.HANDLE
	if !win.OpenProcessToken(win.GetCurrentProcess(), win.TOKEN_QUERY, &token) do return false
	defer win.CloseHandle(token)
	raised, size: u32
	is_one := bool(win.GetTokenInformation(token, .TokenElevation, &raised, size_of(raised), &size)) && raised != 0
	sees_amounts = is_one
	sync.atomic_store(&known, is_one ? 2 : 1)
	return is_one
}

// ── Programs ──

foreign import kernel32 "system:kernel32.lib"
@(default_calling_convention = "system", private = "file")
foreign kernel32 {
	QueryFullProcessImageNameW :: proc(process: win.HANDLE, flags: u32, name: [^]u16, size: ^u32) -> win.BOOL ---
}

process_facts :: proc(pid: i32, uid: u32, whole: bool) -> (f: Facts) {
	if pid <= 4 do return {is_system = true}
	f.parent = parent_of(pid, &f.name)
	handle := win.OpenProcess(win.PROCESS_QUERY_LIMITED_INFORMATION, false, u32(pid))
	if handle == nil {
		f.is_system = true // one of the system's own, or another user's
		return
	}
	defer win.CloseHandle(handle)
	_, f.started_at = process_run(pid)
	path: [1024]u16
	size := u32(len(path))
	if QueryFullProcessImageNameW(handle, 0, raw_data(path[:]), &size) {
		f.path, _ = win.wstring_to_utf8(cstring16(raw_data(path[:])), int(size), context.temp_allocator)
		file_says(cstring16(raw_data(path[:])), &f, whole)
	}
	if whole do f.command = process_command(handle)
	return
}

// What a program's file says about it, whether it runs or not.
@(private = "file")
file_says :: proc(path: cstring16, f: ^Facts, whole: bool) {
	if description := file_description(path); description != "" do f.name = description
	folder: [260]u16
	if n := win.GetWindowsDirectoryW(raw_data(folder[:]), len(folder)); n > 0 {
		windows, _ := win.wstring_to_utf8(cstring16(raw_data(folder[:])), int(n), context.temp_allocator)
		f.is_system = strings.has_prefix(strings.to_lower(f.path, context.temp_allocator), strings.concatenate({strings.to_lower(windows, context.temp_allocator), "\\"}, context.temp_allocator))
		// Something in a folder anyone can write to is no part of Windows, wherever that folder is.
		if is_odd_place(f.path) do f.is_system = false
	}
	if !whole do return
	about: win.WIN32_FILE_ATTRIBUTE_DATA
	if win.GetFileAttributesExW(path, win.GetFileExInfoStandard, &about) {
		ticks := u64(about.ftLastWriteTime.dwHighDateTime) << 32 | u64(about.ftLastWriteTime.dwLowDateTime)
		f.changed_at = f64(ticks) / 1e7 - 11_644_473_600
	}
}

// A program that nobody can ask any more, because it has ended, or of which there are several. The caller owns it.
program_of_file :: proc(path: string) -> ^Program {
	f := Facts{path = path}
	file_says(cstring16(win.utf8_to_wstring(path, context.temp_allocator)), &f, true)
	p := new(Program)
	p.path, p.file_name = strings.clone(path), strings.clone(file_name(path))
	p.name = visible(f.name != "" ? f.name : strings.trim_suffix(file_name(path), ".exe"), NAME_MAX, context.allocator)
	p.is_system, p.changed_at = f.is_system, f.changed_at
	return p
}

// What a program was started with, for whoever may ask about it. In the temp allocator.
@(private = "file")
process_command :: proc(handle: win.HANDLE) -> string {
	COMMAND_LINE :: win.PROCESS_INFO_CLASS(60) // since Windows 8.1
	room := make([]u64, 9 * 1024, context.temp_allocator) // the longest one there can be, and what stands before it
	size: u32
	if win.NtQueryInformationProcess(handle, COMMAND_LINE, raw_data(room), u32(len(room) * size_of(u64)), &size) != 0 do return ""
	text := (^win.UNICODE_STRING)(raw_data(room))
	command, _ := win.wstring_to_utf8(cstring16(text.Buffer), int(text.Length / 2), context.temp_allocator)
	return strings.trim_space(command)
}

// The path in the temp allocator, "" when nothing runs under that number or it is one of the system's own.
process_run :: proc(pid: i32) -> (path: string, started_at: Moment) {
	handle := win.OpenProcess(win.PROCESS_QUERY_LIMITED_INFORMATION, false, u32(pid))
	if handle == nil do return
	defer win.CloseHandle(handle)
	buffer: [1024]u16
	size := u32(len(buffer))
	if QueryFullProcessImageNameW(handle, 0, raw_data(buffer[:]), &size) do path, _ = win.wstring_to_utf8(cstring16(raw_data(buffer[:])), int(size), context.temp_allocator)
	created, over, in_kernel, in_itself: win.FILETIME
	if win.GetProcessTimes(handle, &created, &over, &in_kernel, &in_itself) do started_at = f64(u64(created.dwHighDateTime) << 32 | u64(created.dwLowDateTime)) / 1e7 - 11_644_473_600
	return
}

@(private = "file")
parent_of :: proc(pid: i32, name: ^string) -> i32 {
	snapshot := win.CreateToolhelp32Snapshot(win.TH32CS_SNAPPROCESS, 0)
	if snapshot == win.INVALID_HANDLE_VALUE do return 0
	defer win.CloseHandle(snapshot)
	entry := win.PROCESSENTRY32W{dwSize = size_of(win.PROCESSENTRY32W)}
	for ok := win.Process32FirstW(snapshot, &entry); ok; ok = win.Process32NextW(snapshot, &entry) {
		if entry.th32ProcessID != u32(pid) do continue
		file, _ := win.wstring_to_utf8(cstring16(raw_data(entry.szExeFile[:])), -1, context.temp_allocator)
		name^ = strings.trim_suffix(file, ".exe")
		return i32(entry.th32ParentProcessID)
	}
	return 0
}

// What the file calls itself: "Google Chrome" for chrome.exe.
@(private = "file")
file_description :: proc(path: cstring16) -> string {
	size := win.GetFileVersionInfoSizeW(path, nil)
	if size == 0 || size > 1024 * 1024 do return ""
	data := make([]u8, int(size), context.temp_allocator)
	if !win.GetFileVersionInfoW(path, 0, size, raw_data(data)) do return ""
	languages: ^[2]u16
	length: u32
	if !win.VerQueryValueW(raw_data(data), win.L("\\VarFileInfo\\Translation"), cast(^win.LPVOID)&languages, &length) || length < 4 do return ""
	hex := "0123456789abcdef"
	question := strings.builder_make(context.temp_allocator)
	strings.write_string(&question, "\\StringFileInfo\\")
	for v in languages^ do for shift := uint(12); ; shift -= 4 {
		strings.write_byte(&question, hex[(v >> shift) & 15])
		if shift == 0 do break
	}
	strings.write_string(&question, "\\FileDescription")
	text: win.LPVOID
	if !win.VerQueryValueW(raw_data(data), win.utf8_to_wstring(strings.to_string(question), context.temp_allocator), &text, &length) || length < 2 do return ""
	name, _ := win.wstring_to_utf8(cstring16(cast([^]u16)text), int(length) - 1, context.temp_allocator)
	return strings.trim_space(strings.trim_right(name, "\x00"))
}

// ── Icons ──

foreign import user32 "system:user32.lib"
@(default_calling_convention = "system", private = "file")
foreign user32 {
	PrivateExtractIconsW :: proc(file: cstring16, index, w, h: i32, icons: ^win.HICON, ids: ^u32, count, flags: u32) -> u32 ---
	DrawIconEx :: proc(canvas: win.HDC, x, y: i32, icon: win.HICON, w, h: i32, step: u32, brush: win.HBRUSH, flags: u32) -> win.BOOL ---
}

icon_path :: proc(path: string) -> string { return path }

icon_load :: proc(path: string) -> ^Icon {
	N :: ICON_PIXELS
	handle: win.HICON
	id: u32
	n := PrivateExtractIconsW(win.utf8_to_wstring(path, context.temp_allocator), 0, N, N, &handle, &id, 1, 0)
	if n == 0 || n == 0xffff_ffff || handle == nil do return nil
	defer win.DestroyIcon(handle)
	// Drawn onto an empty picture, so that every kind of icon comes out the same.
	screen := win.GetDC(nil)
	defer win.ReleaseDC(nil, screen)
	canvas := win.CreateCompatibleDC(screen)
	defer win.DeleteDC(canvas)
	info: win.BITMAPINFO
	info.bmiHeader = {biSize = size_of(win.BITMAPINFOHEADER), biWidth = N, biHeight = -N, biPlanes = 1, biBitCount = 32}
	bits: win.LPVOID
	bitmap := win.CreateDIBSection(canvas, &info, win.DIB_RGB_COLORS, &bits, nil, 0)
	if bitmap == nil do return nil
	defer win.DeleteObject(win.HGDIOBJ(bitmap))
	before := win.SelectObject(canvas, win.HGDIOBJ(bitmap))
	defer win.SelectObject(canvas, before)
	DrawIconEx(canvas, 0, 0, handle, N, N, 0, nil, 3)
	pixels := make([]u8, N * N * 4, context.temp_allocator)
	mem.copy(raw_data(pixels), bits, len(pixels))
	has_alpha := false
	for i := 0; i < len(pixels); i += 4 {
		pixels[i], pixels[i + 2] = pixels[i + 2], pixels[i]
		if pixels[i + 3] != 0 do has_alpha = true
	}
	// Icons from before Windows XP have no alpha at all. Those would come out empty.
	if !has_alpha do return nil
	return icon_make(pixels, N, true)
}

window_dress :: proc(window: rawptr) {}

prefers_less_motion :: proc() -> bool {
	SPI_GETCLIENTAREAANIMATION :: 0x1042
	is_on: win.BOOL = true
	win.SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &is_on, 0)
	return !bool(is_on)
}
