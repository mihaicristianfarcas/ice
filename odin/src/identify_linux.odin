package ice

import "core:dynlib"
import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/linux"

// Linux has no signatures. The nearest thing is the package a program came in: only root installs one, and the list of what
// is in it has a checksum of every file. A program whose running code has that checksum counts as part of the system, with
// the package as its name. It says that nobody changed the file, and not that the package is a good one.

process_running :: proc(p: ^Program) -> (r: Running) {
	if p.pid <= 0 || !process_is(p) do return
	exe := fmt.tprintf("/proc/%d/exe", p.pid)
	running, is_readable := file_id(exe)
	there, is_there := file_id(p.path)
	r.pid, r.id = p.pid, running
	r.is_in_place = is_readable && is_there && running == there
	if is_readable do r.key = fmt.tprintf("%s|%d|%d|%d|%d|%d", p.path, running.device, running.inode, running.size, running.modified, running.changed)
	// An update puts another file in its place, and the old one goes on without a name until the program is started again.
	// Nothing at all in its place is what a program does that doesn't want to be found.
	r.is_changed = strings.has_suffix(link_target(exe), " (deleted)") && !is_there ? .Yes : .No
	status, _ := os.read_entire_file(fmt.tprintf("/proc/%d/status", p.pid), context.temp_allocator)
	rest := string(status)
	for line in strings.split_lines_iterator(&rest) do if strings.has_prefix(line, "TracerPid:") do r.is_debugged = strings.trim_space(line[10:]) == "0" ? .No : .Yes
	if environment, err := os.read_entire_file(fmt.tprintf("/proc/%d/environ", p.pid), context.temp_allocator); err == nil {
		libraries := make([dynamic]string, context.temp_allocator)
		// Snaps bring some of their own, from a place that nobody can write to.
		for file in environment_libraries(strings.split(string(environment), "\x00", context.temp_allocator), {"LD_PRELOAD", "LD_AUDIT"}, {}) do if !strings.has_prefix(file, "/snap/") do append(&libraries, file)
		r.injected = libraries[:]
	}
	groups, _ := os.read_entire_file(fmt.tprintf("/proc/%d/cgroup", p.pid), context.temp_allocator)
	r.starts_by = cgroup_service(string(groups))
	// Asked once more, because the number could have gone to another program in between.
	r.is_there = process_is(p)
	return
}

@(private = "file")
link_target :: proc(path: string) -> string {
	buffer: [4 * 1024]u8
	n, err := linux.readlink(strings.clone_to_cstring(path, context.temp_allocator), buffer[:])
	return err == .NONE ? strings.clone(string(buffer[:n]), context.temp_allocator) : ""
}

signer_check :: proc(path: string, r: ^Running) -> Signer {
	exe := fmt.tprintf("/proc/%d/exe", r.pid)
	package_id: string
	switch {
	// Both kinds of folder belong to root, and a snap can't be written to at all.
	case strings.has_prefix(path, "/snap/") || strings.has_prefix(path, "/var/lib/snapd/snap/"):
		_, _, inside := strings.partition(path, "/snap/")
		if r.is_in_place do package_id, _, _ = strings.partition(inside, "/")
	case strings.has_prefix(path, "/app/"): package_id = flatpak_of(path, r)
	case os.exists("/var/lib/dpkg/status"): return dpkg_check(path, exe, r)
	case: return rpm_check(path, exe, r)
	}
	if package_id == "" do return {}
	return {kind = .System, id = package_id}
}

// What the running code and the package say about each other. `r.id` is asked for again, because the number could have gone
// to another program while the file was read.
@(private = "file")
package_verdict :: proc(name, want, got, exe: string, r: ^Running) -> Signer {
	if id, ok := file_id(exe); !ok || id != r.id || got == "" || want == "" do return {}
	if strings.equal_fold(want, got) do return {kind = .System, id = name}
	// In a container the same path is another file, and after an update an older one goes on running. Neither was changed.
	return r.is_in_place ? {kind = .Ad_Hoc, id = name} : {}
}

@(private = "file")
PACKAGED_MAX :: 1024 * 1024 * 1024

// ── dpkg ──

@(private = "file")
DPKG_LISTS :: "/var/lib/dpkg/info"

@(private = "file")
dpkg_check :: proc(path, exe: string, r: ^Running) -> Signer {
	// /bin and /usr/bin are the same folder by now, and packages write either.
	other := strings.has_prefix(path, "/usr/") ? path[4:] : strings.concatenate({"/usr", path}, context.temp_allocator)
	// One package can move a file of another out of the way. Then the lists don't say whose it is.
	diversions, _ := os.read_entire_file("/var/lib/dpkg/diversions", context.temp_allocator)
	rest := string(diversions)
	for line in strings.split_lines_iterator(&rest) do if line == path || line == other do return {}

	name, want := dpkg_find(path, other)
	if name == "" do return {kind = r.is_in_place ? .Nobody : .Unknown}
	return package_verdict(name, want, file_digest(exe, .Insecure_MD5, PACKAGED_MAX), exe, r)
}

// Every package has a list of its own, a few kilobytes each and some megabytes together. The name lives in the temp allocator.
@(private = "file")
dpkg_find :: proc(paths: ..string) -> (name, sum: string) {
	folder, err := linux.open(DPKG_LISTS, {.DIRECTORY, .CLOEXEC})
	if err != .NONE do return
	defer linux.close(folder)
	text := make([dynamic]u8, context.temp_allocator)
	entries: [16 * 1024]u8
	for {
		n, got := linux.getdents(folder, entries[:])
		if got != .NONE || n <= 0 do return
		offset := 0
		for entry in linux.dirent_iterate_buf(entries[:n], &offset) {
			file := linux.dirent_name(entry)
			if !strings.has_suffix(file, ".md5sums") do continue
			path: [512]u8
			fd, opened := linux.openat(folder, strings.unsafe_string_to_cstring(fmt.bprintf(path[:], "%s\x00", file)), {.CLOEXEC})
			if opened != .NONE do continue
			defer linux.close(fd)
			clear(&text)
			for len(text) < 32 * 1024 * 1024 {
				resize(&text, len(text) + 64 * 1024)
				count, failed := linux.read(fd, text[len(text) - 64 * 1024:])
				resize(&text, len(text) - 64 * 1024 + (failed == .NONE ? count : 0))
				if failed != .NONE || count == 0 do break
			}
			for x in paths do if found, ok := md5sums_find(string(text[:]), x); ok {
				name, _, _ = strings.partition(strings.trim_suffix(file, ".md5sums"), ":")
				return strings.clone(name, context.temp_allocator), strings.clone(found, context.temp_allocator)
			}
		}
	}
}

// ── rpm ──

// The part of librpm that `rpm -qf` uses. The library is there wherever packages are made this way.
@(private = "file")
Rpm :: struct {
	__handle:           dynlib.Library,
	rpmReadConfigFiles: proc "c" (file, target: cstring) -> i32,
	rpmtsCreate:        proc "c" () -> rawptr,
	rpmtsFree:          proc "c" (ts: rawptr) -> rawptr,
	rpmtsInitIterator:  proc "c" (ts: rawptr, tag: i32, key: cstring, length: uint) -> rawptr,
	rpmdbNextIterator:  proc "c" (matches: rawptr) -> rawptr,
	rpmdbFreeIterator:  proc "c" (matches: rawptr) -> rawptr,
	headerGetString:    proc "c" (header: rawptr, tag: i32) -> cstring,
	rpmfiNew:           proc "c" (ts, header: rawptr, tag: i32, flags: u32) -> rawptr,
	rpmfiFree:          proc "c" (files: rawptr) -> rawptr,
	rpmfiNext:          proc "c" (files: rawptr) -> i32,
	rpmfiFN:            proc "c" (files: rawptr) -> cstring,
	rpmfiFDigest:       proc "c" (files: rawptr, algorithm: ^i32, length: ^uint) -> [^]u8,
}

@(private = "file")
rpm_check :: proc(path, exe: string, r: ^Running) -> Signer {
	name, want: string
	algorithm: Digest_Kind
	{
		// The library isn't made for several threads. This lock is for it alone, and whoever waits here needs its answer.
		@(static) mutex: sync.Mutex
		sync.guard(&mutex)
		@(static) rpm: Rpm
		@(static) state: enum { New, Ready, Missing }
		if state == .New {
			state = .Missing
			for file in ([?]string{"librpm.so.10", "librpm.so.9", "librpm.so.8", "librpm.so"}) do if n, ok := dynlib.initialize_symbols(&rpm, file); ok && n > 0 {
				if rpm.rpmReadConfigFiles(nil, nil) == 0 do state = .Ready
				break
			}
		}
		// Neither kind of package: Arch, Alpine, NixOS. Then nothing is known, and nothing is said.
		if state != .Ready do return {}
		BY_INSTALLED_FILE, NAME, BASENAMES :: 5040, 1000, 1117
		ts := rpm.rpmtsCreate()
		if ts == nil do return {}
		defer rpm.rpmtsFree(ts)
		matches := rpm.rpmtsInitIterator(ts, BY_INSTALLED_FILE, strings.clone_to_cstring(path, context.temp_allocator), 0)
		defer if matches != nil do rpm.rpmdbFreeIterator(matches)
		header := matches != nil ? rpm.rpmdbNextIterator(matches) : nil
		if header == nil do return {kind = r.is_in_place ? .Nobody : .Unknown}
		name = strings.clone_from_cstring(rpm.headerGetString(header, NAME), context.temp_allocator)
		files := rpm.rpmfiNew(ts, header, BASENAMES, 0)
		if files == nil do return {}
		defer rpm.rpmfiFree(files)
		for rpm.rpmfiNext(files) >= 0 {
			if string(rpm.rpmfiFN(files)) != path do continue
			kind: i32
			length: uint
			sum := rpm.rpmfiFDigest(files, &kind, &length)
			switch kind {
			case 1: algorithm = .Insecure_MD5
			case 8: algorithm = .SHA256
			case 10: algorithm = .SHA512
			case: return {}
			}
			if sum == nil || length == 0 || length > 64 do return {}
			want = string(hex.encode(sum[:length], context.temp_allocator))
			break
		}
	}
	return package_verdict(name, want, file_digest(exe, algorithm, PACKAGED_MAX), exe, r)
}

// ── Flatpak ──

// Inside, every app is called /app. The file that runs has to be the one that the installed app has, because what a program
// says about itself in there is only its own word. One that a person installed for themselves is theirs to change.
@(private = "file")
flatpak_of :: proc(path: string, r: ^Running) -> string {
	info, err := os.read_entire_file(fmt.tprintf("/proc/%d/root/.flatpak-info", r.pid), context.temp_allocator)
	if err != nil do return ""
	rest := string(info)
	for line in strings.split_lines_iterator(&rest) {
		if !strings.has_prefix(line, "name=") do continue
		id := line[5:]
		if !is_package_name(id) do return ""
		installed, ok := file_id(fmt.tprintf("/var/lib/flatpak/app/%s/current/active/files/%s", id, path[len("/app/"):]))
		return ok && installed == r.id ? id : ""
	}
	return ""
}

// ── Files ──

// Few programs write it: curl with --xattr, and some browsers.
file_origin :: proc(path: string) -> string {
	buffer: [2 * 1024]u8
	n := getxattr(strings.clone_to_cstring(path, context.temp_allocator), "user.xdg.origin.url", &buffer, size_of(buffer))
	return n > 0 ? fmt.tprintf("Downloaded from %s", origin_host(string(buffer[:n]))) : ""
}

foreign import libc "system:c"

@(default_calling_convention = "c", private = "file")
foreign libc {
	getxattr :: proc(path, name: cstring, value: rawptr, size: uint) -> int ---
}

// ── What starts by itself ──

// Services are told by the group they run in. These are the programs that a desktop opens when somebody signs in.
@(private = "file")
autostart_folders :: proc() -> [2]string {
	home := os.get_env("HOME", context.temp_allocator)
	return {strings.concatenate({home, "/.config/autostart"}, context.temp_allocator), "/etc/xdg/autostart"}
}

starts_stamp :: proc() -> (stamp: u64) {
	for folder in autostart_folders() do if id, ok := file_id(folder); ok do starts_stamp_add(&stamp, u64(id.changed))
	return
}

starts_read :: proc(labels: ^map[string]string) {
	for folder in autostart_folders() {
		files, err := os.read_all_directory_by_path(folder, context.temp_allocator)
		if err != nil do continue
		for file in files {
			if !strings.has_suffix(file.name, ".desktop") do continue
			if id, ok := file_id(file.fullpath); !ok || id.size > 1024 * 1024 do continue
			text, failed := os.read_entire_file(file.fullpath, context.temp_allocator)
			if failed != nil do continue
			program := autostart_program(string(text))
			if program == "" do continue
			label := fmt.tprintf("Autostart: %s", strings.trim_suffix(file.name, ".desktop"))
			if strings.has_prefix(program, "/") {
				starts_put(labels, path_real(program), label)
				continue
			}
			for place in ([?]string{"/usr/local/bin/", "/usr/bin/", "/bin/"}) {
				whole := strings.concatenate({place, program}, context.temp_allocator)
				if !os.exists(whole) do continue
				starts_put(labels, path_real(whole), label)
				break
			}
		}
	}
}
