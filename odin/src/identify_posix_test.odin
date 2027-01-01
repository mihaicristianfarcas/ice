#+build darwin, linux
package ice

import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:time"

// For a program that is started from it. The folder stays until a later run of the tests: macOS goes on looking at a new
// program for a moment after it started, and when the file goes or changes under it, that part of macOS (`syspolicyd`)
// crashes. Then nothing new starts on this Mac, for up to 80 seconds.
lasting_folder :: proc() -> string {
	temp, _ := os.temp_directory(context.temp_allocator)
	all := path_real(strings.concatenate({strings.trim_suffix(temp, "/"), "/ice-programs"}, context.temp_allocator))
	_ = os.make_directory(all)
	if old, err := os.read_all_directory_by_path(all, context.temp_allocator); err == nil do for folder in old {
		if time.since(folder.modification_time) > 10 * time.Minute do _ = os.remove_all(folder.fullpath)
	}
	folder, _ := os.make_directory_temp(all, "*", context.temp_allocator)
	return path_real(folder)
}

// Whoever starts it ends it with `program_end`.
program_start :: proc(command: []string, environment: []string = nil) -> (pid: i32) {
	words := make([]cstring, len(command) + 1, context.temp_allocator)
	for word, i in command do words[i] = strings.clone_to_cstring(word, context.temp_allocator)
	around := make([]cstring, len(environment) + 1, context.temp_allocator)
	for entry, i in environment do around[i] = strings.clone_to_cstring(entry, context.temp_allocator)
	child: posix.pid_t
	if posix.posix_spawn(&child, words[0], nil, nil, raw_data(words), raw_data(around)) != .NONE do return 0
	// The spawn returns before the other program has begun on Linux. Nothing tells when it has, so this looks a few times.
	for _ in 0 ..< 200 {
		// Its path is known a moment before its words and its environment.
		if path, _ := process_run(i32(child)); path == path_real(command[0]) && process_facts(i32(child), 0, true).command != "" do break
		time.sleep(5 * time.Millisecond)
	}
	return i32(child)
}

// A socket can't be opened as a file, which is how `os.stat` looks.
is_only_ours :: proc(folder, name: string) -> bool {
	found: posix.stat_t
	path := strings.clone_to_cstring(strings.concatenate({folder, name}, context.temp_allocator), context.temp_allocator)
	return posix.stat(path, &found) == .OK && found.st_mode & {.IRUSR, .IWUSR, .IXUSR, .IRGRP, .IWGRP, .IXGRP, .IROTH, .IWOTH, .IXOTH} == {.IRUSR, .IWUSR}
}

program_end :: proc(pid: i32) {
	if pid <= 0 do return
	posix.kill(posix.pid_t(pid), .SIGKILL)
	status: i32
	posix.waitpid(posix.pid_t(pid), &status, {})
}

@(private = "file")
SLEEP :: "/bin/sleep" when ODIN_OS == .Darwin else "/usr/bin/sleep"

@(test)
a_program_of_the_system_is_known_as_one :: proc(t: ^testing.T) {
	pid := program_start({SLEEP, "300"})
	defer program_end(pid)
	p := program_of(pid, 0)
	defer program_free(p)
	program_identify(p, true)
	testing.expect_value(t, p.signer.kind, Signer_Kind.System)
	testing.expect_value(t, p.sha256, "")
	when ODIN_OS == .Darwin {
		testing.expect_value(t, p.signer.id, "com.apple.sleep")
		testing.expect_value(t, len(p.signer.hash), 40)
	} else do testing.expect_value(t, p.signer.id, "coreutils")
	program_identify(p)
	testing.expect(t, p.is_changed == .No && p.is_debugged == .No && len(p.sha256) == 64 && len(p.injected) == 0)
	testing.expect_value(t, p.command, SLEEP + " 300")
	testing.expect_value(t, p.ancestry[0].pid, i32(os.get_pid()))
}

@(test)
libraries_that_were_pushed_in_are_told :: proc(t: ^testing.T) {
	folder := lasting_folder()
	program := strings.concatenate({folder, "/Fake.app/Contents/MacOS/fake"}, context.temp_allocator)
	if !testing.expect(t, tool_make(folder, program)) do return
	when ODIN_OS == .Darwin {
		plist :: `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.fake</string></dict></plist>`
		_ = os.write_entire_file(strings.concatenate({folder, "/Fake.app/Contents/Info.plist"}, context.temp_allocator), plist)
	}
	pid := program_start({program, "--one", "two words", ""}, {"A=b", "DYLD_LIBRARY_PATH=/tmp/libs", "LD_PRELOAD=/tmp/none.so /snap/x/y.so", "Z=z"})
	defer program_end(pid)
	p := program_of(pid, 0)
	defer program_free(p)
	program_identify(p)
	if !testing.expect_value(t, len(p.injected), 1) do return
	testing.expect_value(t, p.injected[0], ODIN_OS == .Darwin ? "DYLD_LIBRARY_PATH=/tmp/libs" : "/tmp/none.so")
	testing.expect_value(t, p.bundle_id, ODIN_OS == .Darwin ? "com.example.fake" : "")
	testing.expect(t, strings.has_suffix(p.command, "fake --one two words"))
	testing.expect_value(t, p.signer.kind, ODIN_OS == .Darwin ? Signer_Kind.Ad_Hoc : Signer_Kind.Nobody)
}

// A small program that waits. The compiler signs it with nobody's certificate on macOS.
tool_make :: proc(folder, program: string) -> bool {
	source := strings.concatenate({folder, "/tool.c"}, context.temp_allocator)
	_ = os.write_entire_file(source, "#include <unistd.h>\nint main(void){sleep(300);}")
	_ = os.make_directory_all(program[:strings.last_index_byte(program, '/')])
	out, code := program_output({ODIN_OS == .Darwin ? "/usr/bin/cc" : "/usr/bin/clang", source, "-o", program}, 60 * time.Second, 64 * 1024)
	delete(out)
	return code == 0
}

when ODIN_OS == .Darwin {

@(test)
a_signature_that_claims_a_name_without_a_certificate_isnt_believed :: proc(t: ^testing.T) {
	folder := lasting_folder()
	program := strings.concatenate({folder, "/tool"}, context.temp_allocator)
	if !testing.expect(t, tool_make(folder, program)) do return
	out, code := program_output({"/usr/bin/codesign", "-f", "-s", "-", "-i", "com.apple.curl", program}, 60 * time.Second, 64 * 1024)
	delete(out)
	if !testing.expect_value(t, code, 0) do return
	pid := program_start({program})
	defer program_end(pid)
	p := program_of(pid, 0)
	defer program_free(p)
	program_identify(p)
	testing.expect(t, p.signer.kind == .Ad_Hoc && p.signer.id == "com.apple.curl" && p.signer.team == "")
	testing.expect_value(t, signer_of_file(program).kind, Signer_Kind.Ad_Hoc)

	// By then macOS has looked at it, see `lasting_folder`. Nothing says when. Then the real one takes its place while it runs.
	time.sleep(2 * time.Second)
	real := strings.concatenate({folder, "/real"}, context.temp_allocator)
	bytes, _ := os.read_entire_file("/usr/bin/curl", context.temp_allocator)
	_ = os.write_entire_file(real, bytes)
	testing.expect(t, os.rename(real, program) == nil)
	testing.expect_value(t, signer_of_file(program).kind, Signer_Kind.System)
	again := program_of(pid, 0)
	defer program_free(again)
	program_identify(again)
	testing.expect(t, again.signer.kind == .Ad_Hoc && again.sha256 != p.sha256)
}

@(test)
a_claim_only_counts_when_the_file_holds_the_code_that_runs :: proc(t: ^testing.T) {
	pid := program_start({SLEEP, "300"})
	defer program_end(pid)
	p := program_of(pid, 0)
	defer program_free(p)
	running := process_running(p)
	hash := running.signer.hash
	check :: proc(path: string, s: Signer) -> Signer_Kind {
		r := Running{signer = s, key = s.hash}
		return signer_check(path, &r).kind
	}
	// Apple's apps that aren't part of the system look self-signed to the kernel.
	testing.expect_value(t, check(SLEEP, {kind = .Ad_Hoc, hash = hash}), Signer_Kind.System)
	testing.expect_value(t, check("/bin/cat", {kind = .Ad_Hoc, hash = hash}), Signer_Kind.Ad_Hoc)
	testing.expect_value(t, check("/bin/gone", {kind = .Ad_Hoc, hash = hash}), Signer_Kind.Ad_Hoc)
	testing.expect_value(t, check("/bin/gone", {kind = .System, hash = hash}), Signer_Kind.System)
	testing.expect_value(t, check("/bin/gone", {.Developer, "FOO1234567", "com.foo", hash}), Signer_Kind.Unknown)
	testing.expect_value(t, check(SLEEP, {kind = .Ad_Hoc, hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}), Signer_Kind.Ad_Hoc)
	// A team that isn't in it, and one that would change the question.
	for team in ([?]string{"FOO1234567", "", `X" or anchor apple or certificate leaf[subject.OU] = "X`}) {
		testing.expectf(t, check(SLEEP, {.Developer, team, "com.foo", hash}) == .Ad_Hoc, "%s", team)
	}
}

} else {

@(test)
a_file_that_no_package_has_belongs_to_nobody_and_one_that_is_gone_is_told :: proc(t: ^testing.T) {
	folder := lasting_folder()
	bytes, _ := os.read_entire_file(SLEEP, context.temp_allocator)
	program := strings.concatenate({folder, "/sleep"}, context.temp_allocator)
	_ = os.write_entire_file(program, bytes, os.Permissions_All)
	pid := program_start({program, "300"})
	defer program_end(pid)
	p := program_of(pid, 0)
	defer program_free(p)
	program_identify(p)
	testing.expect(t, p.signer.kind == .Nobody && p.is_changed == .No)
	// An update puts another one in its place.
	other := strings.concatenate({folder, "/other"}, context.temp_allocator)
	_ = os.write_entire_file(other, "new", os.Permissions_All)
	testing.expect(t, os.rename(other, program) == nil)
	updated := process_running(p)
	testing.expect(t, updated.is_there && updated.is_changed == .No && !updated.is_in_place)
	_ = os.remove(program)
	gone := process_running(p)
	testing.expect(t, gone.is_there && gone.is_changed == .Yes)
}

@(test)
a_file_that_differs_from_its_package_was_changed :: proc(t: ^testing.T) {
	// The program that runs is a copy, and is held against the list of the original.
	pid := program_start({SLEEP, "300"})
	defer program_end(pid)
	p := program_of(pid, 0)
	defer program_free(p)
	r := process_running(p)
	testing.expect(t, r.is_in_place)
	testing.expect_value(t, signer_check(SLEEP, &r).kind, Signer_Kind.System)
	testing.expect_value(t, signer_check("/usr/bin/cat", &r).kind, Signer_Kind.Ad_Hoc)
	r.is_in_place = false
	testing.expect_value(t, signer_check("/usr/bin/cat", &r).kind, Signer_Kind.Unknown)
	r.id.inode += 1
	testing.expect_value(t, signer_check(SLEEP, &r).kind, Signer_Kind.Unknown)
	testing.expect_value(t, signer_check("/app/bin/x", &r).kind, Signer_Kind.Unknown)
}

}
