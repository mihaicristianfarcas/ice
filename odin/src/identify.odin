package ice

import "base:runtime"
import "core:crypto/hash"
import "core:encoding/hex"
import "core:fmt"
import "core:io"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import "core:unicode/utf16"

// Finds out which program is behind a connection, in two steps, because a connection may wait for the first one.
//
// `process_facts` asks the kernel, which takes well under a thousandth of a second: path, command, parents. That has to
// happen while the program still runs. `program_identify` reads files: the checksum, whether the signature is genuine,
// where the program was downloaded from, and whether something starts it by itself.
//
// A process number is used again once its program is gone, so what is said about running code only counts when number, path
// and start still belong together. The rest is kept per file, and a file that was replaced is a new file: its number on the
// disk, size and times say so.

// Hashing more than this takes too long, and hardly any program is larger.
HASHED_MAX :: 64 * 1024 * 1024
IDENTIFIED_MAX :: 512

File_Id :: struct {
	device, inode:     u64,
	size:              i64,
	modified, changed: i64, // nanoseconds, because a build or an update can replace a file twice in a second
}

// What the system says about the code that runs. Texts live in the temp allocator.
Running :: struct {
	is_there:                bool, // and it is still the same program
	signer:                  Signer, // macOS: what the kernel has. Anybody can write a team into a signature, so it isn't checked
	is_changed, is_debugged: Certainty,
	injected:                []string,
	starts_by:               string, // Linux: the service it runs in
	key:                     string, // tells this code from any other, "" when nothing does
	pid:                     i32,
	id:                      File_Id, // Linux: of the file that runs, whatever is in its place by now
	is_in_place:             bool, // the file at its path is the one that runs
}

@(private = "file")
File_Facts :: struct { id: File_Id, sha256, origin: string }

// A no holds for a moment only: the file may be back right away, in the middle of an update. But a program that keeps
// trying mustn't make everybody else wait.
@(private = "file")
Refused :: struct { signer: Signer, at: time.Tick }
@(private = "file")
REFUSED_FOR :: 5 * time.Second

// The caches belong to nobody in particular, so they live on the heap of the process and not in the caller's allocator.
@(private = "file")
known: struct {
	mutex:   sync.Mutex, // never held while a file is read
	files:   Recent(string, File_Facts),
	signers: Recent(string, Signer),
	refused: Recent(string, Refused),
}

// Fills in who signed it, the checksum, what starts it, where it came from. Slow: never on the main thread, and never while
// a connection waits, except for `only_signer`. That takes a few thousandths of a second the first time and nothing after.
// It can be called from several threads. The texts it replaces are freed, and the new ones belong to the program, both with
// `context.allocator`.
program_identify :: proc(p: ^Program, only_signer := false) {
	if p.path == "" do return
	running := process_running(p)
	if running.is_there {
		signer_put(&p.signer, signer_of_running(p.path, &running))
		p.is_changed, p.is_debugged = running.is_changed, running.is_debugged
	}
	if only_signer do return

	if running.is_there {
		for text in p.injected do delete(text)
		delete(p.injected)
		p.injected = nil
		if len(running.injected) > 0 {
			p.injected = make([]string, len(running.injected))
			for text, i in running.injected do p.injected[i] = visible(text, 400, context.allocator)
		}
	}
	if facts, ok := file_facts(p.path); ok {
		text_put(&p.sha256, facts.sha256)
		text_put(&p.origin, facts.origin)
		p.changed_at = f64(facts.id.modified) / 1e9
	}
	starts := starts_by(p.path)
	text_put(&p.starts_by, starts != "" || !running.is_there ? starts : running.starts_by)
}

// Whether the number of a program still belongs to the same run of it.
process_is :: proc(p: ^Program) -> bool {
	path, started_at := process_run(p.pid)
	return path == p.path && (p.started_at == 0 || started_at == p.started_at)
}

@(private = "file")
text_put :: proc(place: ^string, text: string) {
	if place^ == text do return
	fresh := visible(text, 1_000, context.allocator)
	delete(place^)
	place^ = fresh
}

@(private = "file")
signer_put :: proc(place: ^Signer, s: Signer) {
	place.kind = s.kind
	text_put(&place.team, s.team)
	text_put(&place.id, s.id)
	text_put(&place.hash, s.hash)
}

// Only what was checked counts: a claim that can't be checked, because the file is gone or has other code in it by now, is
// Unknown. Otherwise a program could claim any team and then put a genuine file in its place, or take its own away.
@(private = "file")
signer_of_running :: proc(path: string, r: ^Running) -> Signer {
	if r.key == "" do return {kind = r.signer.kind == .Nobody ? .Nobody : .Unknown, id = r.signer.id}
	{
		sync.guard(&known.mutex)
		if s := recent_get(&known.signers, r.key); s != nil do return signer_clone(s^, context.temp_allocator)
		if no := recent_get(&known.refused, r.key); no != nil && time.tick_since(no.at) < REFUSED_FOR do return signer_clone(no.signer, context.temp_allocator)
	}
	s := signer_check(path, r)
	// macOS: the key is the hash of the running code, and a yes stays true when the file changes under it. Elsewhere the key
	// names one version of a file, so a no is for good as well.
	is_for_good := s.kind == .System || s.kind == .Developer || ODIN_OS != .Darwin && s.kind != .Unknown
	if ODIN_OS != .Darwin && !is_settled(&r.id) do return s
	context.allocator = runtime.heap_allocator()
	sync.guard(&known.mutex)
	if known.signers.limit == 0 {
		known.signers.limit, known.refused.limit = IDENTIFIED_MAX, 64
		known.signers.drops = proc(key: string, s: Signer) { signer_drop(key, s) }
		known.refused.drops = proc(key: string, r: Refused) { signer_drop(key, r.signer) }
	}
	recent_remove(&known.refused, r.key)
	if is_for_good {
		recent_remove(&known.signers, r.key)
		recent_add(&known.signers, strings.clone(r.key), signer_clone(s, context.allocator))
	} else {
		recent_add(&known.refused, strings.clone(r.key), Refused{signer_clone(s, context.allocator), time.tick_now()})
	}
	return s
}

@(private = "file")
signer_clone :: proc(s: Signer, allocator: runtime.Allocator) -> Signer {
	return {s.kind, strings.clone(s.team, allocator), strings.clone(s.id, allocator), strings.clone(s.hash, allocator)}
}

@(private = "file")
signer_drop :: proc(key: string, s: Signer) {
	context.allocator = runtime.heap_allocator()
	delete(key); delete(s.team); delete(s.id); delete(s.hash)
}

// ── Files ──

// The texts live in the temp allocator.
@(private = "file")
file_facts :: proc(path: string) -> (facts: File_Facts, ok: bool) {
	id := file_id(path) or_return
	{
		sync.guard(&known.mutex)
		if f := recent_get(&known.files, path); f != nil && f.id == id {
			return {id, strings.clone(f.sha256, context.temp_allocator), strings.clone(f.origin, context.temp_allocator)}, true
		}
	}
	facts = {id, id.size > 0 && id.size <= HASHED_MAX ? file_sha256(path) : "", file_origin(path)}
	if !is_settled(&id) do return facts, true
	context.allocator = runtime.heap_allocator()
	sync.guard(&known.mutex)
	if known.files.limit == 0 {
		known.files.limit = IDENTIFIED_MAX
		known.files.drops = proc(key: string, f: File_Facts) {
			context.allocator = runtime.heap_allocator()
			delete(key); delete(f.sha256); delete(f.origin)
		}
	}
	recent_remove(&known.files, path)
	recent_add(&known.files, strings.clone(path), File_Facts{id, strings.clone(facts.sha256), strings.clone(facts.origin)})
	return facts, true
}

// Linux writes down times in steps of up to a hundredth of a second, so a file can change once more without looking any
// different. What was only just written is read again the next time.
@(private = "file")
is_settled :: proc(id: ^File_Id) -> bool { return now_moment() - f64(id.changed) / 1e9 > 0.05 }

file_sha256 :: proc(path: string) -> string { return file_digest(path, .SHA256, HASHED_MAX) }

Digest_Kind :: hash.Algorithm

// In hex and in the temp allocator, "" when the file can't be read or is larger than `most`.
file_digest :: proc(path: string, kind: Digest_Kind, most: int) -> string {
	file, err := os.open(path)
	if err != nil do return ""
	defer os.close(file)
	ctx: hash.Context
	hash.init(&ctx, kind)
	buffer := make([]u8, 256 * 1024, context.temp_allocator)
	total := 0
	for {
		n, failed := os.read(file, buffer)
		if n > 0 do hash.update(&ctx, buffer[:n])
		total += n
		if total > most do return ""
		if failed == io.Error.EOF || failed == nil && n <= 0 do break
		if failed != nil do return ""
	}
	sum: [hash.MAX_DIGEST_SIZE]u8
	length := hash.digest_size(&ctx)
	hash.final(&ctx, sum[:length])
	return string(hex.encode(sum[:length], context.temp_allocator))
}

// ── What starts by itself ──

// Read again when one of the places has changed, which their own times say. A changed file inside a folder doesn't show
// that way, so once an hour they are read in any case.
STARTS_OLD :: 1 * time.Hour
STARTS_MAX :: 10_000

@(private = "file")
starts: struct {
	mutex:   sync.Mutex,
	labels:  map[string]string,
	stamp:   u64,
	read_at: time.Tick,
	is_read: bool,
}

// The text lives in the temp allocator.
@(private = "file")
starts_by :: proc(path: string) -> string {
	stamp := starts_stamp()
	is_old: bool
	{
		sync.guard(&starts.mutex)
		is_old = !starts.is_read || starts.stamp != stamp || time.tick_since(starts.read_at) > STARTS_OLD
	}
	if is_old {
		fresh := make(map[string]string, runtime.heap_allocator())
		starts_read(&fresh)
		old: map[string]string
		{
			sync.guard(&starts.mutex)
			old, starts.labels = starts.labels, fresh
			starts.stamp, starts.read_at, starts.is_read = stamp, time.tick_now(), true
		}
		starts_free(&old)
	}
	key := starts_key(path)
	real := starts_key(path_real(path))
	sync.guard(&starts.mutex)
	if label, ok := starts.labels[key]; ok do return strings.clone(label, context.temp_allocator)
	if label, ok := starts.labels[real]; ok do return strings.clone(label, context.temp_allocator)
	// A helper counts for the whole app.
	when ODIN_OS == .Darwin {
		at := strings.index(path, ".app/")
		if at < 0 do return ""
		best, best_label: string
		for program, label in starts.labels do if strings.has_prefix(program, path[:at + 5]) && (best == "" || program < best) do best, best_label = program, label
		return strings.clone(best_label, context.temp_allocator)
	} else do return ""
}

@(private = "file")
starts_free :: proc(labels: ^map[string]string) {
	for program, label in labels { delete(program, runtime.heap_allocator()); delete(label, runtime.heap_allocator()) }
	delete(labels^)
}

// For the system's part. The first one that starts a program is the one that is told.
starts_put :: proc(labels: ^map[string]string, program, label: string) {
	if program == "" || len(labels) >= STARTS_MAX do return
	key := starts_key(program)
	if key in labels do return
	labels[strings.clone(key, runtime.heap_allocator())] = visible(label, 300, runtime.heap_allocator())
}

@(private = "file")
starts_key :: proc(path: string) -> string {
	when ODIN_OS == .Windows do return strings.to_lower(path, context.temp_allocator)
	else do return path
}

// One number for the times of all the places.
starts_stamp_add :: proc(stamp: ^u64, value: u64) {
	stamp^ ~= value
	stamp^ *= 0x100_0000_01b3
}

// ── What the systems write down, read here so that every test machine tries it ──

// Libraries that were pushed into a program through its environment. `whole` are lists of files, `folders`
// say where to look first, and are told with their name.
environment_libraries :: proc(environment: []string, whole, folders: []string) -> []string {
	INJECTED_MAX :: 16
	found := make([dynamic]string, context.temp_allocator)
	for entry in environment {
		name, _, value := strings.partition(entry, "=")
		if value == "" do continue
		for x in whole do if name == x do for file in strings.split_multi(value, {":", " "}, context.temp_allocator) {
			if file != "" && len(found) < INJECTED_MAX do append(&found, file[:min(len(file), 256)])
		}
		for x in folders do if name == x && len(found) < INJECTED_MAX do append(&found, fmt.tprintf("%s=%s", name, value[:min(len(value), 256)]))
	}
	return found[:]
}

// What macOS keeps of how a program was started: how many arguments, the file, empty bytes, the arguments, the environment.
procargs_parse :: proc(bytes: []u8) -> (arguments, environment: []string) {
	if len(bytes) < 5 do return
	count := int(u32(bytes[0]) | u32(bytes[1]) << 8 | u32(bytes[2]) << 16 | u32(bytes[3]) << 24)
	rest := string(bytes[4:])
	skip := strings.index_byte(rest, 0)
	if skip < 0 do return
	rest = strings.trim_left(rest[skip:], "\x00")
	words := make([dynamic]string, context.temp_allocator)
	next :: proc(rest: ^string) -> (word: string, ok: bool) {
		end := strings.index_byte(rest^, 0)
		if end < 0 do return
		word = rest[:end]
		rest^ = rest[end + 1:]
		return word, true
	}
	for len(words) < min(count, 200) do append(&words, next(&rest) or_break)
	arguments = words[:]
	for _ in len(words) ..< count do _ = next(&rest) or_break
	more := make([dynamic]string, context.temp_allocator)
	for len(more) < 1_000 {
		word := next(&rest) or_break
		if word == "" do break // the kernel's own notes come after that
		append(&more, word)
	}
	return arguments, more[:]
}

// "0083;66f1c2aa;Safari;6A…" is "Downloaded via Safari on 2024-09-23".
quarantine_text :: proc(raw: string) -> string {
	text := strings.trim_space(raw)
	if text == "" do return ""
	parts := strings.split_n(text, ";", 4, context.temp_allocator)
	if len(parts) < 3 do return fmt.tprintf("Quarantined (%s)", text)
	date := ""
	if seconds, ok := strconv.parse_u64(parts[1], 16); ok && seconds > 0 && seconds < 1 << 36 {
		when_, _ := time.time_to_datetime(time.unix(i64(seconds), 0))
		date = fmt.tprintf(" on %04d-%02d-%02d", when_.year, when_.month, when_.day)
	}
	agent := strings.trim_space(parts[2])
	return agent != "" ? fmt.tprintf("Downloaded via %s%s", agent, date) : fmt.tprintf("Quarantined%s", date)
}

// The Mark of the Web, a small text that Windows keeps beside a file.
zone_text :: proc(raw: string) -> string {
	rest := raw
	zone, from, page: string
	for line in strings.split_lines_iterator(&rest) {
		name, _, value := strings.partition(strings.trim_space(line), "=")
		switch strings.trim_space(name) {
		case "ZoneId": zone = strings.trim_space(value)
		case "HostUrl": from = strings.trim_space(value)
		case "ReferrerUrl": page = strings.trim_space(value)
		}
	}
	if from == "" || !strings.contains(from, "://") do from = page
	if from != "" do return fmt.tprintf("Downloaded from %s", origin_host(from))
	return zone == "3" || zone == "4" ? "Downloaded from the internet" : ""
}

// Only the site. The rest of a download address can hold a key.
origin_host :: proc(address: string) -> string {
	_, _, rest := strings.partition(address, "://")
	if rest == "" do rest = address
	if end := strings.index_any(rest, "/?#"); end >= 0 do rest = rest[:end]
	return rest[strings.last_index_byte(rest, '@') + 1:]
}

// The checksum that a package has for a file. The lists have it as "<md5>  usr/bin/curl", one line each.
md5sums_find :: proc(text, path: string) -> (sum: string, ok: bool) {
	want := strings.trim_prefix(path, "/")
	if want == "" do return
	rest := text
	for {
		at := strings.index(rest, want)
		if at < 0 do return
		end := at + len(want)
		is_line := at >= 34 && rest[at - 1] == ' ' && rest[at - 2] == ' ' && (at == 34 || rest[at - 35] == '\n') && (end == len(rest) || rest[end] == '\n')
		if is_line do return rest[at - 34:at - 2], true
		rest = rest[end:]
	}
}

// "0::/system.slice/ssh.service" is a service. A scope is what somebody started, in a terminal or from a menu.
cgroup_service :: proc(text: string) -> string {
	rest := text
	for line in strings.split_lines_iterator(&rest) {
		if !strings.has_prefix(line, "0::") && !strings.contains(line, ":name=systemd:") do continue
		unit := line[strings.last_index_byte(line, '/') + 1:]
		if strings.has_suffix(unit, "@autostart.service") {
			name := strings.trim_prefix(strings.trim_suffix(unit, "@autostart.service"), "app-")
			name, _ = strings.replace_all(name, "\\x2d", "-", context.temp_allocator)
			return fmt.tprintf("Autostart: %s", name)
		}
		// These come and go with whoever asks for them, and `user@1000.service` holds everything of a person.
		if !strings.has_suffix(unit, ".service") || strings.has_prefix(unit, "user@") || strings.has_prefix(unit, "dbus-:") || strings.has_prefix(unit, "run-") do continue
		return fmt.tprintf("Service: %s", unit)
	}
	return ""
}

// The program in a command line of Windows, where the quotes are missing now and then: C:\Program Files\A\b.exe -x
command_program :: proc(command: string) -> string {
	text := strings.trim_space(command)
	if strings.has_prefix(text, "\"") {
		end := strings.index_byte(text[1:], '"')
		return end < 0 ? text[1:] : text[1:end + 1]
	}
	lower := strings.to_lower(text, context.temp_allocator)
	if at := strings.index(lower, ".exe"); at >= 0 && len(lower) == len(text) do return text[:at + 4]
	word, _, _ := strings.partition(text, " ")
	return word
}

// The program of a desktop entry that is opened at sign-in, "" when somebody turned it off.
autostart_program :: proc(text: string) -> (program: string) {
	rest := text
	is_main := false
	for line in strings.split_lines_iterator(&rest) {
		if strings.has_prefix(line, "[") { is_main = line == "[Desktop Entry]"; continue }
		if !is_main do continue
		if line == "Hidden=true" || line == "X-GNOME-Autostart-enabled=false" do return ""
		if !strings.has_prefix(line, "Exec=") || program != "" do continue
		for word in strings.fields(line[5:], context.temp_allocator) {
			if word == "env" || strings.contains(word, "=") do continue
			program = strings.trim(word, "\"'")
			break
		}
	}
	return
}

// Letters, digits and what else a package can be called. Nothing that leads to another folder.
is_package_name :: proc(name: string) -> bool {
	for c in transmute([]u8)name do switch c {
	case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '.', '-', '_', '+':
	case: return false
	}
	return name != "" && len(name) <= 255 && !strings.contains(name, "..")
}

// What a scheduled task of Windows starts. The file is XML, mostly in UTF-16.
task_commands :: proc(bytes: []u8) -> []string {
	COMMANDS_MAX :: 32
	text := string(bytes)
	if len(bytes) >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe do text = text_of_utf16(bytes[2:])
	commands := make([dynamic]string, context.temp_allocator)
	for len(commands) < COMMANDS_MAX {
		_, start, rest := strings.partition(text, "<Command>")
		command, end, after := strings.partition(rest, "</Command>")
		if start == "" || end == "" do break
		command, _ = strings.replace_all(command, "&quot;", "\"", context.temp_allocator)
		command, _ = strings.replace_all(command, "&amp;", "&", context.temp_allocator)
		append(&commands, strings.trim_space(command))
		text = after
	}
	return commands[:]
}

// The program that a shortcut of Windows opens, "" when it leads somewhere else. The format is MS-SHLLINK.
shortcut_target :: proc(bytes: []u8) -> string {
	HEADER :: 0x4c
	number :: proc(b: []u8, at: int) -> int { return at < 0 || at + 4 > len(b) ? 0 : int(u32(b[at]) | u32(b[at + 1]) << 8 | u32(b[at + 2]) << 16 | u32(b[at + 3]) << 24) }
	if len(bytes) < HEADER || number(bytes, 0) != HEADER do return ""
	flags, at := number(bytes, 0x14), HEADER
	if flags & 1 != 0 { // a list of ids comes first
		if at + 2 > len(bytes) do return ""
		at += 2 + (int(bytes[at]) | int(bytes[at + 1]) << 8)
	}
	if flags & 2 == 0 || at + 28 > len(bytes) do return ""
	info := bytes[at:]
	size := number(info, 0)
	if size < 28 || size > len(info) do return ""
	info = info[:size]
	if number(info, 8) & 1 == 0 do return "" // on another computer
	if number(info, 4) >= 0x24 {
		if start := number(info, 28); start > 0 && start < size {
			end := start
			for end + 1 < size && (info[end] != 0 || info[end + 1] != 0) do end += 2
			return text_of_utf16(info[start:end])
		}
	}
	start := number(info, 16)
	if start <= 0 || start >= size do return ""
	path := string(info[start:])
	if end := strings.index_byte(path, 0); end >= 0 do path = path[:end]
	return path
}

// In the temp allocator.
text_of_utf16 :: proc(bytes: []u8) -> string {
	units := make([]u16, len(bytes) / 2, context.temp_allocator)
	for &u, i in units do u = u16(bytes[2 * i]) | u16(bytes[2 * i + 1]) << 8
	out := make([]u8, len(units) * 3, context.temp_allocator)
	return string(out[:utf16.decode_to_utf8(out, units)])
}
