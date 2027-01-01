#+build windows
package ice

import "core:os"
import "core:strings"
import "core:testing"

@(test)
windows_own_programs_are_known_by_their_catalog :: proc(t: ^testing.T) {
	root := os.get_env("SystemRoot", context.temp_allocator)
	for name in ([?]string{`\System32\cmd.exe`, `\System32\svchost.exe`}) {
		s := signer_of_file(strings.concatenate({root, name}, context.temp_allocator))
		testing.expectf(t, s.kind == .System && strings.has_prefix(s.team, "Microsoft Windows"), "%s: %v", name, s)
	}
	testing.expect_value(t, signer_of_file(`C:\nothing\here.exe`).kind, Signer_Kind.Unknown)
}

@(test)
a_program_that_nobody_signed_runs_from_its_own_file :: proc(t: ^testing.T) {
	p := program_of(i32(os.get_pid()), 0)
	defer program_free(p)
	r := process_running(p)
	testing.expect(t, r.is_there && r.is_in_place && r.key != "")
	program_identify(p)
	testing.expect_value(t, p.signer.kind, Signer_Kind.Nobody)
}

@(test)
the_note_of_a_browser_is_read_from_beside_the_file :: proc(t: ^testing.T) {
	folder, _ := os.make_directory_temp("", "ice-*", context.temp_allocator)
	defer os.remove_all(folder)
	path := strings.concatenate({folder, `\tool.exe`}, context.temp_allocator)
	_ = os.write_entire_file(path, "one")
	testing.expect_value(t, file_origin(path), "")
	_ = os.write_entire_file(strings.concatenate({path, ":Zone.Identifier"}, context.temp_allocator), "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://dl.example.com/tool.exe\r\n")
	testing.expect_value(t, file_origin(path), "Downloaded from dl.example.com")
}
