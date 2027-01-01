package ice

import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strings"
import CF "core:sys/darwin/CoreFoundation"
import Sec "core:sys/darwin/Security"

// Who signed a program, as macOS knows it: the kernel for the code that runs, and Apple's certificates for whether it's true.

foreign import libc "system:System"

@(default_calling_convention = "c", private = "file")
foreign libc {
	csops :: proc(pid: i32, operation: u32, data: rawptr, size: uint) -> i32 ---
	getxattr :: proc(path, name: cstring, value: rawptr, size: uint, position: u32, options: i32) -> int ---
}

@(private = "file")
Code_Question :: enum u32 { Status = 0, Hash = 5, Id = 11, Team = 14 }
@(private = "file")
Code_Flag :: enum u32 { Valid = 0, Ad_Hoc = 1, Platform = 26, Debugged = 28, Signed = 29 }

process_running :: proc(p: ^Program) -> (r: Running) {
	if p.pid <= 0 || !process_is(p) do return
	// The kernel's word can't be out of date, and asking takes microseconds.
	flags: bit_set[Code_Flag; u32]
	if csops(p.pid, u32(Code_Question.Status), &flags, size_of(flags)) != 0 do return
	r.is_changed = .Valid in flags ? .No : .Yes
	r.is_debugged = .Debugged in flags ? .Yes : .No
	r.signer.id, r.signer.team = code_text(p.pid, .Id), code_text(p.pid, .Team)
	hash: [20]u8
	if csops(p.pid, u32(Code_Question.Hash), &hash, size_of(hash)) == 0 do r.signer.hash = string(hex.encode(hash[:], context.temp_allocator))
	switch {
	case .Signed not_in flags: r.signer = {kind = .Nobody}
	case .Ad_Hoc in flags: r.signer.kind = .Ad_Hoc
	case r.signer.team != "": r.signer.kind = .Developer
	case .Platform in flags: r.signer.kind = .System
	case: r.signer.kind = .Ad_Hoc
	}
	r.key = r.signer.hash
	_, environment := process_words(p.pid)
	r.injected = environment_libraries(environment, {"DYLD_INSERT_LIBRARIES"}, {"DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH"})
	// Asked once more, because the number could have gone to another program in between.
	r.is_there = process_is(p)
	return
}

// Text comes with 8 bytes in front, the last 4 of them its whole length.
@(private = "file")
code_text :: proc(pid: i32, question: Code_Question) -> string {
	buffer: [1024]u8
	if csops(pid, u32(question), &buffer, size_of(buffer)) != 0 do return ""
	return strings.clone_from_cstring(cstring(raw_data(buffer[8:len(buffer) - 1])), context.temp_allocator)
}

// Whether the signature of a running program is what it claims. It reads the signature and not the whole file. Nothing here
// causes traffic of its own.
signer_check :: proc(path: string, r: ^Running) -> Signer {
	claimed := r.signer
	nobody := Signer{.Ad_Hoc, "", claimed.id, claimed.hash}
	question: string
	switch claimed.kind {
	case .Nobody, .Unknown: return claimed
	case .Developer:
		ok: bool
		if question, ok = team_question(claimed.team); !ok do return nobody
	// Apple's apps that aren't part of the system look to the kernel as if they had signed themselves.
	case .System, .Ad_Hoc:
		if claimed.team != "" do return nobody
		question = APPLES_OWN
	}
	is_in_file := false
	for processor in ([?]i32{0x0100_000c, 0x0100_0007}) { // ARM and Intel: a file for both has two hashes
		code := code_of_file(path, processor)
		if code == nil do continue
		defer CF.Release(CF.TypeRef(code))
		if !code_holds(code, fmt.tprintf("cdhash H\"%s\"", claimed.hash)) do continue
		is_in_file = true
		if code_holds(code, question) do return {claimed.kind == .Developer ? .Developer : .System, claimed.team, claimed.id, claimed.hash}
	}
	// No program can claim to be part of the system: the kernel found that out by itself when it started. So its word is enough
	// while an update of macOS has already put a newer file in the place of the old one.
	if claimed.kind == .System do return claimed
	if is_in_file || claimed.kind == .Ad_Hoc do return nobody
	return {.Unknown, "", claimed.id, claimed.hash}
}

// Who signed a program or an app that needn't run, for a rule made in Settings. The texts live in the temp allocator.
signer_of_file :: proc(path: string) -> (s: Signer) {
	code := code_of_file(path, 0)
	if code == nil do return {kind = .Nobody}
	defer CF.Release(CF.TypeRef(code))
	info: CF.DictionaryRef
	if Sec.SecCodeCopySigningInformation(code, transmute(Sec.SecCSFlags)u32(Sec.kSecCSSigningInformation), &info) != 0 || info == nil do return {kind = .Nobody}
	defer CF.Release(CF.TypeRef(info))
	s.id = text_of_cf(CF.DictionaryGetValue(info, rawptr(Sec.kSecCodeInfoIdentifier)))
	if unique := CF.DictionaryGetValue(info, rawptr(Sec.kSecCodeInfoUnique)); unique != nil {
		data := CF.DataRef(unique)
		s.hash = string(hex.encode(([^]u8)(CF.DataGetBytePtr(data))[:CF.DataGetLength(data)], context.temp_allocator))
	}
	team := text_of_cf(CF.DictionaryGetValue(info, rawptr(Sec.kSecCodeInfoTeamIdentifier)))
	question, has_team := team_question(team)
	switch {
	case s.id == "": s.kind = .Nobody
	case code_holds(code, APPLES_OWN): s.kind = .System
	case has_team && code_holds(code, question): s.kind, s.team = .Developer, team
	case: s.kind = .Ad_Hoc
	}
	return
}

@(private = "file")
APPLES_OWN :: "anchor apple"

// The App Store signs with a certificate of its own, so there the team isn't in the certificate. A team that isn't made of
// letters and digits could change the question.
@(private = "file")
team_question :: proc(team: string) -> (question: string, ok: bool) {
	for c in team do switch c {
	case '0' ..= '9', 'A' ..= 'Z', 'a' ..= 'z':
	case: return
	}
	if team == "" do return
	return fmt.tprintf("anchor apple generic and (certificate leaf[subject.OU] = \"%s\" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)", team), true
}

// The caller releases it. `processor` 0: whatever this Mac would run.
@(private = "file")
code_of_file :: proc(path: string, processor: i32) -> (code: Sec.SecStaticCodeRef) {
	if path == "" do return
	url := CF.URLCreateFromFileSystemRepresentation(nil, raw_data(path), CF.Index(len(path)), false)
	if url == nil do return
	defer CF.Release(CF.TypeRef(url))
	if processor == 0 {
		if Sec.SecStaticCodeCreateWithPath(url, {}, &code) != 0 do return nil
		return
	}
	processor := processor
	number := CF.NumberCreate(nil, .SInt32Type, &processor)
	defer CF.Release(CF.TypeRef(number))
	key, value := rawptr(Sec.kSecCodeAttributeArchitecture), rawptr(number)
	attributes := CF.DictionaryCreate(nil, &key, &value, 1, &CF.kTypeDictionaryKeyCallBacks, &CF.kTypeDictionaryValueCallBacks)
	defer CF.Release(CF.TypeRef(attributes))
	if Sec.SecStaticCodeCreateWithPathAndAttributes(url, {}, attributes, &code) != 0 do return nil
	return
}

// Checks the certificates and not every file of the bundle, which can take seconds for a large app.
@(private = "file")
code_holds :: proc(code: Sec.SecStaticCodeRef, question: string) -> bool {
	NO_NETWORK :: 1 << 29
	text := cf_string(question)
	if text == nil do return false
	defer CF.Release(CF.TypeRef(text))
	requirement: Sec.SecRequirementRef
	if Sec.SecRequirementCreateWithString(text, {}, &requirement) != 0 do return false
	defer CF.Release(CF.TypeRef(requirement))
	flags := transmute(Sec.SecCSFlags)u32(Sec.kSecCSDoNotValidateExecutable | Sec.kSecCSDoNotValidateResources | NO_NETWORK)
	return Sec.SecStaticCodeCheckValidity(code, flags, requirement) == 0
}

// The caller releases it.
cf_string :: proc(text: string) -> CF.StringRef {
	return CF.StringCreateWithBytes(nil, raw_data(text), CF.Index(len(text)), CF.StringEncoding(CF.StringBuiltInEncodings.UTF8), false)
}

// In the temp allocator, "" when it is something else.
text_of_cf :: proc(value: rawptr) -> string {
	if value == nil || CF.GetTypeID(CF.TypeRef(value)) != CF.StringGetTypeID() do return ""
	return CF.StringCopyToOdinString(CF.StringRef(value), context.temp_allocator)
}

// ── Files ──

// What the program itself carries, or else the app around it.
file_origin :: proc(path: string) -> string {
	attribute :: proc(path: string) -> string {
		buffer: [512]u8
		n := getxattr(strings.clone_to_cstring(path, context.temp_allocator), "com.apple.quarantine", &buffer, size_of(buffer), 0, 0)
		return n > 0 ? strings.clone(string(buffer[:n]), context.temp_allocator) : ""
	}
	if own := attribute(path); own != "" do return quarantine_text(own)
	at := strings.index(path, ".app/")
	return at < 0 ? "" : quarantine_text(attribute(path[:at + 4]))
}

// The identifier of the app a program belongs to: the nearest folder above it that ends in `.app`. It is what the app calls
// itself, and anybody can write one. Read each time, because that is only once per program that starts.
bundle_of :: proc(path: string) -> string {
	folder := path
	for _ in 0 ..< 6 {
		slash := strings.last_index_byte(folder, '/')
		if slash <= 0 do return ""
		folder = folder[:slash]
		if strings.has_suffix(folder, ".app") do break
	}
	if !strings.has_suffix(folder, ".app") do return ""
	plist := plist_read(strings.concatenate({folder, "/Contents/Info.plist"}, context.temp_allocator))
	if plist == nil do return ""
	defer CF.Release(CF.TypeRef(plist))
	return plist_text(plist, "CFBundleIdentifier")
}

@(private = "file")
PLIST_MAX :: 4 * 1024 * 1024

// The caller releases it.
@(private = "file")
plist_read :: proc(path: string) -> CF.DictionaryRef {
	if id, ok := file_id(path); !ok || id.size > PLIST_MAX do return nil
	bytes, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil || len(bytes) == 0 do return nil
	data := CF.DataCreate(nil, raw_data(bytes), CF.Index(len(bytes)))
	defer CF.Release(CF.TypeRef(data))
	plist := CF.PropertyListCreateWithData(nil, data, 0, nil, nil)
	if plist == nil do return nil
	if CF.GetTypeID(CF.TypeRef(plist)) == CF.DictionaryGetTypeID() do return CF.DictionaryRef(plist)
	CF.Release(CF.TypeRef(plist))
	return nil
}

// The first of the keys that has a text, or a list that starts with one.
plist_text :: proc(plist: CF.DictionaryRef, keys: ..string) -> string {
	for key in keys {
		name := cf_string(key)
		defer CF.Release(CF.TypeRef(name))
		value := CF.DictionaryGetValue(plist, rawptr(name))
		if value != nil && CF.GetTypeID(CF.TypeRef(value)) == CF.ArrayGetTypeID() {
			list := CF.ArrayRef(value)
			value = CF.ArrayGetCount(list) > 0 ? CF.ArrayGetValueAtIndex(list, 0) : nil
		}
		if text := text_of_cf(value); text != "" do return text
	}
	return ""
}

// ── What starts by itself ──

@(private = "file")
Start_Folder :: struct { path, kind, app: string, changed: i64 }

@(private = "file")
start_folders :: proc() -> []Start_Folder {
	folders := make([dynamic]Start_Folder, context.temp_allocator)
	add :: proc(folders: ^[dynamic]Start_Folder, path, kind: string, app := "") {
		if id, ok := file_id(path); ok do append(folders, Start_Folder{path, kind, app, id.changed})
	}
	add(&folders, "/Library/LaunchDaemons", "LaunchDaemon")
	add(&folders, "/Library/LaunchAgents", "LaunchAgent")
	if users, err := os.read_all_directory_by_path("/Users", context.temp_allocator); err == nil {
		for user in users do if !strings.has_prefix(user.name, ".") && user.name != "Shared" do add(&folders, fmt.tprintf("/Users/%s/Library/LaunchAgents", user.name), "LaunchAgent")
	}
	if apps, err := os.read_all_directory_by_path("/Applications", context.temp_allocator); err == nil do for entry in apps {
		if !strings.has_suffix(entry.name, ".app") do continue
		app := fmt.tprintf("/Applications/%s", entry.name)
		add(&folders, fmt.tprintf("%s/Contents/Library/LaunchAgents", app), "App LaunchAgent", app)
		add(&folders, fmt.tprintf("%s/Contents/Library/LaunchDaemons", app), "App LaunchDaemon", app)
	}
	return folders[:]
}

starts_stamp :: proc() -> (stamp: u64) {
	for folder in start_folders() {
		starts_stamp_add(&stamp, u64(len(folder.path)))
		starts_stamp_add(&stamp, u64(folder.changed))
	}
	return
}

starts_read :: proc(labels: ^map[string]string) {
	for folder in start_folders() {
		items, err := os.read_all_directory_by_path(folder.path, context.temp_allocator)
		if err != nil do continue
		for item in items do if strings.has_suffix(item.name, ".plist") {
			plist := plist_read(item.fullpath)
			if plist == nil do continue
			defer CF.Release(CF.TypeRef(plist))
			program := plist_text(plist, "BundleProgram", "Program", "ProgramArguments")
			if program == "" do continue
			if !strings.has_prefix(program, "/") && folder.app != "" do program = fmt.tprintf("%s/%s", folder.app, program)
			label := plist_text(plist, "Label")
			if label == "" do label = strings.trim_suffix(item.name, ".plist")
			label = fmt.tprintf("%s: %s", folder.kind, label)
			starts_put(labels, program, label)
			// Homebrew points at a link, and the kernel reports the file behind it.
			starts_put(labels, path_real(program), label)
		}
	}
}
