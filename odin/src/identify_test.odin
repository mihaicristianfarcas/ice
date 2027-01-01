package ice

import "base:runtime"
import "core:math/rand"
import "core:os"
import "core:strings"
import "core:testing"

@(private = "file")
NO_PROCESS :: 0x7fff_fff0 // no program has this number

@(test)
a_program_is_described_at_once_and_completed_from_its_file :: proc(t: ^testing.T) {
	p := program_of(i32(os.get_pid()), 0)
	defer program_free(p)
	testing.expect(t, p.path != "" && p.command != "" && p.started_at > 1e9 && p.sha256 == "" && p.signer.kind == .Unknown)
	if testing.expect(t, len(p.ancestry) >= 1) {
		testing.expect_value(t, p.ancestry[0].pid, i32(os.get_ppid()))
		when ODIN_OS != .Windows do testing.expect_value(t, p.ancestry[len(p.ancestry) - 1].pid, 1)
	}
	path, command := strings.clone(p.path, context.temp_allocator), strings.clone(p.command, context.temp_allocator)
	program_identify(p)
	testing.expect(t, p.path == path && p.command == command && p.signer.kind != .Developer && p.signer.kind != .System)
	testing.expect(t, p.is_changed != .Yes)
	if id, ok := file_id(p.path); testing.expect(t, ok) && id.size <= HASHED_MAX do testing.expect_value(t, len(p.sha256), 64)
}

@(test)
a_program_that_was_replaced_is_hashed_again_even_within_the_same_second :: proc(t: ^testing.T) {
	folder, _ := os.make_directory_temp("", "ice-*", context.temp_allocator)
	defer os.remove_all(folder)
	path := strings.concatenate({folder, "/tool"}, context.temp_allocator)
	p := Program{path = strings.clone(path), pid = NO_PROCESS, name = strings.clone("tool")}
	defer wire_free(&p)
	_ = os.write_entire_file(path, "one")
	program_identify(&p)
	first := strings.clone(p.sha256, context.temp_allocator)
	_ = os.write_entire_file(path, "two")
	program_identify(&p)
	testing.expect_value(t, first, "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed")
	testing.expect_value(t, p.sha256, "3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3")
	// Nothing runs under that number, so nothing is said about who signed it.
	testing.expect(t, p.signer.kind == .Unknown && p.changed_at > 1e9)
}

// The number of a program is used again once it is gone.
@(test)
another_program_with_the_same_number_isnt_the_same_one :: proc(t: ^testing.T) {
	p := program_of(i32(os.get_pid()), 0)
	defer program_free(p)
	testing.expect(t, process_running(p).is_there)
	p.started_at -= 100
	testing.expect(t, !process_running(p).is_there)
	p.started_at += 100
	delete(p.path)
	p.path = strings.clone("/usr/bin/curl")
	testing.expect(t, !process_running(p).is_there)
}

@(test)
how_a_program_was_started_is_taken_apart :: proc(t: ^testing.T) {
	bytes := "\x03\x00\x00\x00/bin/tool\x00\x00\x00\x00tool\x00two words\x00\x00A=b\x00DYLD_LIBRARY_PATH=/tmp/libs\x00DYLD_INSERT_LIBRARIES=/a.dylib:/b.dylib\x00\x00note=1\x00"
	arguments, environment := procargs_parse(transmute([]u8)bytes)
	if !testing.expect(t, len(arguments) == 3 && len(environment) == 3) do return
	testing.expect(t, arguments[0] == "tool" && arguments[1] == "two words" && arguments[2] == "")
	libraries := environment_libraries(environment, {"DYLD_INSERT_LIBRARIES"}, {"DYLD_LIBRARY_PATH"})
	if !testing.expect_value(t, len(libraries), 3) do return
	testing.expect(t, libraries[0] == "DYLD_LIBRARY_PATH=/tmp/libs" && libraries[1] == "/a.dylib" && libraries[2] == "/b.dylib")
}

@(test)
a_download_says_where_it_came_from :: proc(t: ^testing.T) {
	testing.expect_value(t, quarantine_text("0083;66f1c2aa;Safari;6A1B"), "Downloaded via Safari on 2024-09-23")
	testing.expect_value(t, quarantine_text("0083;0;Safari;"), "Downloaded via Safari")
	testing.expect_value(t, quarantine_text("0083;66f1c2aa;;"), "Quarantined on 2024-09-23")
	testing.expect_value(t, quarantine_text("odd"), "Quarantined (odd)")
	testing.expect_value(t, quarantine_text("  "), "")
	testing.expect_value(t, zone_text("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/x\r\nHostUrl=https://me:pw@dl.example.com/f.exe?key=1\r\n"), "Downloaded from dl.example.com")
	testing.expect_value(t, zone_text("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n"), "Downloaded from the internet")
	testing.expect_value(t, zone_text("[ZoneTransfer]\r\nZoneId=1\r\n"), "")
}

@(test)
only_the_whole_line_of_a_file_is_its_checksum :: proc(t: ^testing.T) {
	list := "0123456789abcdef0123456789abcdef  usr/bin/curl\nfedcba9876543210fedcba9876543210  usr/bin/curl-config\n11111111111111111111111111111111  opt/usr/bin/tool"
	sum, ok := md5sums_find(list, "/usr/bin/curl")
	testing.expect(t, ok && sum == "0123456789abcdef0123456789abcdef")
	sum, ok = md5sums_find(list, "/usr/bin/curl-config")
	testing.expect(t, ok && sum == "fedcba9876543210fedcba9876543210")
	sum, ok = md5sums_find(list, "/opt/usr/bin/tool")
	testing.expect(t, ok && sum == "11111111111111111111111111111111")
	for path in ([?]string{"/usr/bin/tool", "/usr/bin/cur", "/bin/curl", "/", ""}) {
		_, ok = md5sums_find(list, path)
		testing.expectf(t, !ok, "%s", path)
	}
}

@(test)
a_service_is_told_from_what_somebody_opened :: proc(t: ^testing.T) {
	testing.expect_value(t, cgroup_service("0::/system.slice/ssh.service\n"), "Service: ssh.service")
	testing.expect_value(t, cgroup_service("0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.example.Sync@autostart.service\n"), "Autostart: org.example.Sync")
	for text in ([?]string{"0::/user.slice/user-1000.slice/session-3.scope", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-firefox-123.scope", "0::/user.slice/user@1000.service", "0::/", "", "1:name=x:/a.service"}) {
		testing.expectf(t, cgroup_service(text) == "", "%s", text)
	}
	testing.expect_value(t, autostart_program("[Desktop Entry]\nExec=env A=b \"/opt/sync/sync\" --quiet\n[Desktop Action x]\nExec=other"), "/opt/sync/sync")
	testing.expect_value(t, autostart_program("[Desktop Entry]\nExec=sync\nHidden=true"), "")
}

@(test)
what_windows_starts_is_read_from_its_command :: proc(t: ^testing.T) {
	testing.expect_value(t, command_program(`"C:\Program Files\A\a.exe" --quiet`), `C:\Program Files\A\a.exe`)
	testing.expect_value(t, command_program(`C:\Program Files\A\a.exe --quiet`), `C:\Program Files\A\a.exe`)
	testing.expect_value(t, command_program(`tool -x`), "tool")
	testing.expect_value(t, command_program(`"C:\a`), `C:\a`)

	commands := task_commands(transmute([]u8)string("<Task><Exec><Command>\"C:\\a &amp; b\\x.exe\"</Command></Exec><Exec><Command>y.exe</Command></Exec><Command>cut"))
	testing.expect(t, len(commands) == 2 && commands[0] == `"C:\a & b\x.exe"` && commands[1] == "y.exe")
	wide := []u8{0xff, 0xfe, '<', 0, 'C', 0, 'o', 0, 'm', 0, 'm', 0, 'a', 0, 'n', 0, 'd', 0, '>', 0, 'z', 0, '<', 0, '/', 0, 'C', 0, 'o', 0, 'm', 0, 'm', 0, 'a', 0, 'n', 0, 'd', 0, '>', 0}
	commands = task_commands(wide)
	testing.expect(t, len(commands) == 1 && commands[0] == "z")

	testing.expect_value(t, shortcut_target(shortcut_make()), `C:\Apps\sync.exe`)
	testing.expect_value(t, shortcut_target({}), "")
}

@(private = "file")
shortcut_make :: proc() -> []u8 {
	b := make([dynamic]u8, 0x4c, context.temp_allocator)
	b[0], b[0x14] = 0x4c, 3
	append(&b, 4, 0, 9, 9, 9, 9) // the ids
	path := `C:\Apps\sync.exe`
	append(&b, u8(28 + len(path) + 1), 0, 0, 0, 28, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	append(&b, path)
	append(&b, 0)
	return b[:]
}

@(test)
noise_says_nothing_about_a_program_and_ends_nothing :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 11)
	seeds := [?]string {
		"\x03\x00\x00\x00/bin/tool\x00\x00tool\x00a\x00\x00DYLD_INSERT_LIBRARIES=/a:/b\x00\x00",
		"0083;66f1c2aa;Safari;6A1B",
		"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://dl.example.com/f.exe\r\n",
		"0123456789abcdef0123456789abcdef  usr/bin/curl\nfedcba9876543210fedcba9876543210  usr/bin/x",
		"0::/system.slice/ssh.service\n",
		"[Desktop Entry]\nExec=env A=b \"/opt/sync/sync\" --quiet\n",
		`"C:\Program Files\A\a.exe" --quiet`,
		"\xff\xfe<\x00C\x00o\x00m\x00m\x00a\x00n\x00d\x00>\x00z\x00",
		string(shortcut_make()),
	}
	for round in 0 ..< NOISE_ROUNDS {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		bytes := damaged(transmute([]u8)seeds[round % len(seeds)])
		text := string(bytes)
		_, environment := procargs_parse(bytes)
		environment_libraries(environment, {"DYLD_INSERT_LIBRARIES"}, {"A"})
		quarantine_text(text)
		zone_text(text)
		md5sums_find(text, "/usr/bin/curl")
		cgroup_service(text)
		autostart_program(text)
		command_program(text)
		task_commands(bytes)
		shortcut_target(bytes)
	}
}
