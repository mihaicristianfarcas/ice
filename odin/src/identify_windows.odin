package ice

import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strings"
import win "core:sys/windows"

// Who signed a program, as Windows sees it. Its own programs are mostly signed in catalogs, which are lists of checksums
// beside the files, and most others in the file itself. Nothing here causes traffic: whether a certificate was taken back
// isn't asked.

foreign import kernel32 "system:kernel32.lib"
foreign import wintrust "system:wintrust.lib"
foreign import crypt32 "system:crypt32.lib"

@(default_calling_convention = "system", private = "file")
foreign kernel32 {
	CheckRemoteDebuggerPresent :: proc(process: win.HANDLE, is_debugged: ^win.BOOL) -> win.BOOL ---
}

@(default_calling_convention = "system", private = "file")
foreign wintrust {
	WinVerifyTrust :: proc(window: win.HWND, action: ^win.GUID, data: ^Trust_Data) -> i32 ---
	WTHelperProvDataFromStateData :: proc(state: win.HANDLE) -> rawptr ---
	WTHelperGetProvSignerFromChain :: proc(data: rawptr, index: u32, is_counter: win.BOOL, counter: u32) -> ^Trust_Signer ---
	CryptCATAdminAcquireContext2 :: proc(admin: ^win.HANDLE, subsystem: ^win.GUID, algorithm: cstring16, policy: rawptr, flags: u32) -> win.BOOL ---
	CryptCATAdminCalcHashFromFileHandle2 :: proc(admin, file: win.HANDLE, length: ^u32, hash: [^]u8, flags: u32) -> win.BOOL ---
	CryptCATAdminEnumCatalogFromHash :: proc(admin: win.HANDLE, hash: [^]u8, length, flags: u32, previous: ^win.HANDLE) -> win.HANDLE ---
	CryptCATCatalogInfoFromContext :: proc(catalog: win.HANDLE, info: ^Catalog_Info, flags: u32) -> win.BOOL ---
	CryptCATAdminReleaseCatalogContext :: proc(admin, catalog: win.HANDLE, flags: u32) -> win.BOOL ---
	CryptCATAdminReleaseContext :: proc(admin: win.HANDLE, flags: u32) -> win.BOOL ---
}

@(default_calling_convention = "system", private = "file")
foreign crypt32 {
	CertGetNameStringW :: proc(certificate: rawptr, kind, flags: u32, extra: rawptr, name: [^]u16, length: u32) -> u32 ---
	CertVerifyCertificateChainPolicy :: proc(policy: uintptr, chain: rawptr, question: ^Chain_Question, answer: ^Chain_Answer) -> win.BOOL ---
}

@(private = "file")
Trust_Data :: struct {
	size:               u32,
	callback, sip:      rawptr,
	ui, revocation:     u32,
	kind:               u32,
	what:               rawptr, // a Trust_File or a Trust_Catalog
	action:             u32,
	state:              win.HANDLE,
	url:                cstring16,
	flags, ui_context:  u32,
	settings:           rawptr,
}
@(private = "file")
Trust_File :: struct { size: u32, path: cstring16, file: win.HANDLE, subject: rawptr }
@(private = "file")
Trust_Catalog :: struct {
	size, version:           u32,
	catalog, member, path:   cstring16,
	file:                    win.HANDLE,
	hash:                    [^]u8,
	hash_length:             u32,
	catalog_context:         rawptr,
	admin:                   win.HANDLE,
}
@(private = "file")
Catalog_Info :: struct { size: u32, path: [260]u16 }
@(private = "file")
Trust_Signer :: struct {
	size:                        u32,
	verified_at:                 win.FILETIME,
	certificates_count:          u32,
	certificates:                ^Trust_Certificate,
	kind:                        u32,
	signer:                      rawptr,
	error, counters_count:       u32,
	counters, chain:             rawptr,
}
@(private = "file")
Trust_Certificate :: struct { size: u32, certificate: rawptr }
@(private = "file")
Chain_Question :: struct { size, flags: u32, extra: rawptr }
@(private = "file")
Chain_Answer :: struct { size, error: u32, chain, element: i32, extra: rawptr }

process_running :: proc(p: ^Program) -> (r: Running) {
	if p.pid <= 4 || !process_is(p) do return
	// Which libraries somebody had it load isn't written down anywhere on Windows, so `injected` stays empty.
	limited := win.OpenProcess(win.PROCESS_QUERY_LIMITED_INFORMATION | win.SYNCHRONIZE, false, u32(p.pid))
	if limited == nil do return
	defer win.CloseHandle(limited)
	if whole := win.OpenProcess(win.PROCESS_QUERY_INFORMATION, false, u32(p.pid)); whole != nil {
		is_debugged: win.BOOL
		if CheckRemoteDebuggerPresent(whole, &is_debugged) do r.is_debugged = is_debugged ? .Yes : .No
		win.CloseHandle(whole)
	}
	if id, ok := file_id(p.path); ok {
		r.pid, r.id = p.pid, id
		// The file of a program that runs can't be written to, but it can be given another name, and another file its place.
		r.is_in_place = file_runs(limited, p.path) || p.started_at > 0 && f64(id.changed) / 1e9 <= p.started_at
		if r.is_in_place do r.key = fmt.tprintf("%s|%d|%d|%d|%d|%d", p.path, id.device, id.inode, id.size, id.modified, id.changed)
	}
	r.is_there = process_is(p)
	return
}

// Whether a program was started from the file that is there now. Windows compares the two itself. The question isn't
// documented, so only its yes counts, and without one the time of the last change decides.
@(private = "file")
file_runs :: proc(process: win.HANDLE, path: string) -> bool {
	IMAGE_FILE_MAPPING :: 30
	file := win.CreateFileW(win.utf8_to_wstring(path, context.temp_allocator), win.FILE_EXECUTE | win.SYNCHRONIZE, win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE, nil, win.OPEN_EXISTING, 0, nil)
	if file == win.INVALID_HANDLE_VALUE do return false
	defer win.CloseHandle(file)
	return win.NtQueryInformationProcess(process, win.PROCESS_INFO_CLASS(IMAGE_FILE_MAPPING), &file, size_of(file), nil) == 0
}

signer_check :: proc(path: string, r: ^Running) -> Signer {
	s := signer_of_file(path)
	// Replaced while it was read.
	if id, ok := file_id(path); !ok || id != r.id do return {}
	return s
}

// Who signed a program that needn't run, for a rule made in Settings. The texts live in the temp allocator.
signer_of_file :: proc(path: string) -> Signer {
	wide := win.utf8_to_wstring(path, context.temp_allocator)
	file := win.CreateFileW(wide, win.GENERIC_READ, win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE, nil, win.OPEN_EXISTING, 0, nil)
	if file == win.INVALID_HANDLE_VALUE do return {}
	defer win.CloseHandle(file)
	own := Trust_File{size_of(Trust_File), wide, file, nil}
	if s := signature_ask(1, &own); s.kind != .Nobody do return s

	admin: win.HANDLE
	if !CryptCATAdminAcquireContext2(&admin, nil, win.L("SHA256"), nil, 0) do return {}
	defer CryptCATAdminReleaseContext(admin, 0)
	hash: [64]u8
	length := u32(len(hash))
	if !CryptCATAdminCalcHashFromFileHandle2(admin, file, &length, raw_data(hash[:]), 0) do return {}
	catalog := CryptCATAdminEnumCatalogFromHash(admin, raw_data(hash[:]), length, 0, nil)
	if catalog == nil do return {kind = .Nobody}
	defer CryptCATAdminReleaseCatalogContext(admin, catalog, 0)
	info := Catalog_Info{size = size_of(Catalog_Info)}
	if !CryptCATCatalogInfoFromContext(catalog, &info, 0) do return {}
	member := win.utf8_to_wstring(strings.to_upper(string(hex.encode(hash[:length], context.temp_allocator)), context.temp_allocator), context.temp_allocator)
	listed := Trust_Catalog{size = size_of(Trust_Catalog), catalog = cstring16(raw_data(info.path[:])), member = member, path = wide, file = file, hash = raw_data(hash[:]), hash_length = length, admin = admin}
	return signature_ask(2, &listed)
}

@(private = "file")
signature_ask :: proc(kind: u32, what: rawptr) -> (s: Signer) {
	generic := win.GUID{0x00AAC56B, 0xCD44, 0x11D0, {0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}
	NO_WINDOW, VERIFY, CLOSE :: 2, 1, 2
	NO_REVOCATION, ONLY_WHAT_IS_HERE :: 0x10, 0x1000
	data := Trust_Data{size = size_of(Trust_Data), ui = NO_WINDOW, kind = kind, what = what, action = VERIFY, flags = NO_REVOCATION | ONLY_WHAT_IS_HERE}
	// This one says that there is nobody to ask.
	nobody := win.HWND(win.INVALID_HANDLE_VALUE)
	result := u32(WinVerifyTrust(nobody, &generic, &data))
	defer {
		data.action = CLOSE
		WinVerifyTrust(nobody, &generic, &data)
	}
	switch result {
	case 0:
	// No signature, or a kind of file that can't have one.
	case 0x800B_0100, 0x800B_0001, 0x800B_0003: return {kind = .Nobody}
	// A signature that doesn't hold, whatever it says: another file, nobody's certificate, or one that is over.
	case: return {kind = .Ad_Hoc}
	}
	state := WTHelperProvDataFromStateData(data.state)
	if state == nil do return
	signer := WTHelperGetProvSignerFromChain(state, 0, false, 0)
	if signer == nil || signer.certificates_count == 0 || signer.certificates == nil do return
	SIMPLE_NAME :: 4
	name: [256]u16
	n := CertGetNameStringW(signer.certificates.certificate, SIMPLE_NAME, 0, nil, raw_data(name[:]), len(name))
	if n <= 1 do return
	team, _ := win.wstring_to_utf8(cstring16(raw_data(name[:])), int(n) - 1, context.temp_allocator)
	// The name alone could be on a certificate that somebody made this computer trust. Microsoft's own root can't be.
	if (team == "Microsoft Windows" || team == "Microsoft Windows Publisher") && is_microsofts(signer.chain) do return {kind = .System, team = team}
	return {kind = .Developer, team = team}
}

@(private = "file")
is_microsofts :: proc(chain: rawptr) -> bool {
	MICROSOFT_ROOT :: 7
	question := Chain_Question{size = size_of(Chain_Question)}
	answer := Chain_Answer{size = size_of(Chain_Answer)}
	return chain != nil && bool(CertVerifyCertificateChainPolicy(MICROSOFT_ROOT, chain, &question, &answer)) && answer.error == 0
}

// ── Files ──

file_id :: proc(path: string) -> (id: File_Id, ok: bool) {
	if path == "" do return
	READ_ATTRIBUTES :: 0x80
	file := win.CreateFileW(win.utf8_to_wstring(path, context.temp_allocator), READ_ATTRIBUTES, win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE, nil, win.OPEN_EXISTING, win.FILE_FLAG_BACKUP_SEMANTICS, nil)
	if file == win.INVALID_HANDLE_VALUE do return
	defer win.CloseHandle(file)
	about: win.BY_HANDLE_FILE_INFORMATION
	times: win.FILE_BASIC_INFO
	if !win.GetFileInformationByHandle(file, &about) || !win.GetFileInformationByHandleEx(file, .FileBasicInfo, &times, size_of(times)) do return
	id = {device = u64(about.dwVolumeSerialNumber), inode = u64(about.nFileIndexHigh) << 32 | u64(about.nFileIndexLow), size = i64(about.nFileSizeHigh) << 32 | i64(about.nFileSizeLow)}
	id.modified, id.changed = nanoseconds(i64(times.LastWriteTime)), nanoseconds(i64(times.ChangeTime))
	return id, true
}

// Windows counts in steps of 100 ns since 1601.
@(private = "file")
nanoseconds :: proc(ticks: i64) -> i64 { return (ticks - 116_444_736_000_000_000) * 100 }

path_real :: proc(path: string) -> string { return path }

// The browser leaves a note beside what it downloads, in a second stream of the same file.
file_origin :: proc(path: string) -> string {
	note := strings.concatenate({path, ":Zone.Identifier"}, context.temp_allocator)
	file := win.CreateFileW(win.utf8_to_wstring(note, context.temp_allocator), win.GENERIC_READ, win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE, nil, win.OPEN_EXISTING, 0, nil)
	if file == win.INVALID_HANDLE_VALUE do return ""
	defer win.CloseHandle(file)
	buffer: [8 * 1024]u8
	n: u32
	if !win.ReadFile(file, &buffer, size_of(buffer), &n, nil) do return ""
	return zone_text(string(buffer[:n]))
}

// ── What starts by itself ──

@(private = "file")
Run_Key :: struct { root: win.HKEY, path: string }

@(private = "file")
run_keys :: proc() -> [5]Run_Key {
	me, everybody := win.HKEY_CURRENT_USER, win.HKEY_LOCAL_MACHINE
	return {
		{me, `Software\Microsoft\Windows\CurrentVersion\Run`},
		{me, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
		{everybody, `Software\Microsoft\Windows\CurrentVersion\Run`},
		{everybody, `Software\Microsoft\Windows\CurrentVersion\RunOnce`},
		{everybody, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
	}
}

@(private = "file")
SERVICES :: `SYSTEM\CurrentControlSet\Services`

@(private = "file")
startup_folders :: proc() -> [2]string {
	folders: [2]string
	mine, everybodys := win.FOLDERID_Startup, win.FOLDERID_CommonStartup
	for id, i in ([2]^win.GUID{&mine, &everybodys}) {
		path: win.LPWSTR
		if win.SHGetKnownFolderPath(id, 0, nil, &path) == 0 do folders[i], _ = win.wstring_to_utf8(cstring16(path), -1, context.temp_allocator)
		win.CoTaskMemFree(path)
	}
	return folders
}

@(private = "file")
tasks_folder :: proc() -> string { return strings.concatenate({windows_folder(), `\System32\Tasks`}, context.temp_allocator) }

@(private = "file")
windows_folder :: proc() -> string {
	folder: [260]u16
	n := win.GetWindowsDirectoryW(raw_data(folder[:]), len(folder))
	path, _ := win.wstring_to_utf8(cstring16(raw_data(folder[:])), int(min(n, len(folder))), context.temp_allocator)
	return path
}

starts_stamp :: proc() -> (stamp: u64) {
	keys := make([dynamic]Run_Key, context.temp_allocator)
	for key in run_keys() do append(&keys, key)
	append(&keys, Run_Key{win.HKEY_LOCAL_MACHINE, SERVICES})
	for k in keys {
		key: win.HKEY
		if win.RegOpenKeyExW(k.root, win.utf8_to_wstring(k.path, context.temp_allocator), 0, win.KEY_READ, &key) != 0 do continue
		defer win.RegCloseKey(key)
		changed: win.FILETIME
		if win.RegQueryInfoKeyW(key, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, &changed) == 0 do starts_stamp_add(&stamp, u64(changed.dwHighDateTime) << 32 | u64(changed.dwLowDateTime))
	}
	for folder in startup_folders() do if id, ok := file_id(folder); ok do starts_stamp_add(&stamp, u64(id.changed))
	if id, ok := file_id(tasks_folder()); ok do starts_stamp_add(&stamp, u64(id.changed))
	return
}

starts_read :: proc(labels: ^map[string]string) {
	NAMES_MAX :: 5_000
	for k in run_keys() {
		key: win.HKEY
		if win.RegOpenKeyExW(k.root, win.utf8_to_wstring(k.path, context.temp_allocator), 0, win.KEY_READ, &key) != 0 do continue
		defer win.RegCloseKey(key)
		for i in 0 ..< u32(NAMES_MAX) {
			name: [512]u16
			length := u32(len(name))
			if win.RegEnumValueW(key, i, raw_data(name[:]), &length, nil, nil, nil, nil) != 0 do break
			command := registry_text(key, nil, cstring16(raw_data(name[:])))
			label, _ := win.wstring_to_utf8(cstring16(raw_data(name[:])), int(length), context.temp_allocator)
			starts_put(labels, command_program(command), fmt.tprintf("Login item: %s", label))
		}
	}

	services: win.HKEY
	if win.RegOpenKeyExW(win.HKEY_LOCAL_MACHINE, win.L(SERVICES), 0, win.KEY_READ, &services) == 0 {
		defer win.RegCloseKey(services)
		for i in 0 ..< u32(NAMES_MAX) {
			name: [512]u16
			length := u32(len(name))
			if win.RegEnumKeyExW(services, i, raw_data(name[:]), &length, nil, nil, nil, nil) != 0 do break
			wide := cstring16(raw_data(name[:]))
			// Programs only, and not drivers. The ones that are switched off start nothing.
			OWN_OR_SHARED_PROCESS, SWITCHED_OFF :: 0x30, 4
			if registry_number(services, wide, win.L("Type")) & OWN_OR_SHARED_PROCESS == 0 || registry_number(services, wide, win.L("Start")) == SWITCHED_OFF do continue
			program := windows_path(command_program(registry_text(services, wide, win.L("ImagePath"))))
			// One program for a hundred services. Its path doesn't say which.
			if strings.has_suffix(strings.to_lower(program, context.temp_allocator), `\svchost.exe`) do continue
			label, _ := win.wstring_to_utf8(wide, int(length), context.temp_allocator)
			starts_put(labels, program, fmt.tprintf("Service: %s", label))
		}
	}

	for folder in startup_folders() {
		if folder == "" do continue
		files, err := os.read_all_directory_by_path(folder, context.temp_allocator)
		if err != nil do continue
		for file in files {
			if file.name == "desktop.ini" do continue
			program := file.fullpath
			if strings.has_suffix(strings.to_lower(file.name, context.temp_allocator), ".lnk") {
				bytes, failed := file_small(file.fullpath, 1024 * 1024)
				if !failed do program = shortcut_target(bytes)
			}
			starts_put(labels, program, fmt.tprintf("Startup folder: %s", file.name))
		}
	}
	tasks_read(labels, tasks_folder(), "", 0)
}

// Only administrators can read most of them, so an ordinary user sees few or none.
@(private = "file")
tasks_read :: proc(labels: ^map[string]string, folder, place: string, depth: int) {
	if depth > 6 do return
	files, err := os.read_all_directory_by_path(folder, context.temp_allocator)
	if err != nil do return
	for file in files {
		name := fmt.tprintf(`%s\%s`, place, file.name)
		if file.type == .Directory { tasks_read(labels, file.fullpath, name, depth + 1); continue }
		bytes, failed := file_small(file.fullpath, 1024 * 1024)
		if failed do continue
		for command in task_commands(bytes) do starts_put(labels, windows_path(command_program(registry_expand(command))), fmt.tprintf("Scheduled task: %s", name))
	}
}

@(private = "file")
file_small :: proc(path: string, most: i64) -> (bytes: []u8, failed: bool) {
	if id, ok := file_id(path); !ok || id.size > most do return nil, true
	read, err := os.read_entire_file(path, context.temp_allocator)
	return read, err != nil
}

// Services write their path the way the kernel does: \SystemRoot\System32\a.exe, \??\C:\a.exe or System32\a.exe.
@(private = "file")
windows_path :: proc(path: string) -> string {
	rest := strings.trim_prefix(path, `\??\`)
	lower := strings.to_lower(rest, context.temp_allocator)
	if strings.has_prefix(lower, `\systemroot\`) do return strings.concatenate({windows_folder(), rest[len(`\systemroot`):]}, context.temp_allocator)
	if strings.has_prefix(lower, `system32\`) do return strings.concatenate({windows_folder(), `\`, rest}, context.temp_allocator)
	return rest
}

// With the variables in it filled in.
@(private = "file")
registry_text :: proc(key: win.HKEY, folder, name: cstring16) -> string {
	text: [4 * 1024]u16
	size := u32(size_of(text))
	if win.RegGetValueW(key, folder, name, win.RRF_RT_REG_SZ, nil, &text, &size) != 0 || size < 2 do return ""
	result, _ := win.wstring_to_utf8(cstring16(raw_data(text[:])), -1, context.temp_allocator)
	return result
}

@(private = "file")
registry_number :: proc(key: win.HKEY, folder, name: cstring16) -> (value: u32) {
	size := u32(size_of(value))
	if win.RegGetValueW(key, folder, name, win.RRF_RT_REG_DWORD, nil, &value, &size) != 0 do return 0
	return
}

@(private = "file")
registry_expand :: proc(text: string) -> string {
	if !strings.contains(text, "%") do return text
	out: [4 * 1024]u16
	n := win.ExpandEnvironmentStringsW(win.utf8_to_wstring(text, context.temp_allocator), raw_data(out[:]), len(out))
	if n == 0 || n > len(out) do return text
	result, _ := win.wstring_to_utf8(cstring16(raw_data(out[:])), -1, context.temp_allocator)
	return result
}
