package ice

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/darwin"
import "core:sys/posix"
import "core:time"

// Installing on a Mac: a daemon of launchd. The program lies in /Library/Application Support, what it keeps in /var/db.

SERVICE_FOLDER :: "/var/db/ice-odin"
SERVICE_RUN_FOLDER :: "/var/run/ice-odin"
@(private = "file")
PROGRAM_FOLDER :: "/Library/Application Support/Ice Odin Service"
@(private = "file")
LABEL :: "ice.odin.service"
@(private = "file")
DEFINITION :: "/Library/LaunchDaemons/" + LABEL + ".plist"

// It finds its library beside itself, where only root can write. The one it was built with can belong to a user, and
// whoever can change that one could otherwise run anything as root.
SERVICE_PLIST :: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>` + LABEL + `</string>
	<key>ProgramArguments</key><array><string>` + PROGRAM_FOLDER + `/ice</string><string>service</string></array>
	<key>EnvironmentVariables</key><dict>
		<key>DYLD_LIBRARY_PATH</key><string>` + PROGRAM_FOLDER + `</string>
		<key>HOME</key><string>` + SERVICE_FOLDER + `</string>
	</dict>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
	<key>ProcessType</key><string>Background</string>
	<key>Umask</key><integer>63</integer>
</dict>
</plist>
`

service_presence :: proc() -> Service_Presence { return service_presence_of(DEFINITION, PROGRAM_FOLDER) }

// Both ask for the administrator in the way the system does it. `problem` is in words for the reader, and lives until the
// temporary memory of the thread is freed. They wait for the person at the keyboard, so never on the main thread.
service_install :: proc() -> (problem: string) { return ask(fmt.tprintf("--install --owner %s", user_id()), "Ice wants to watch in the background.") }
service_remove :: proc() -> (problem: string) { return ask("--remove", "Ice wants to remove the part of it that watches in the background.") }

@(private = "file")
ask :: proc(what, why: string) -> (problem: string) {
	path, err := os.get_executable_path(context.temp_allocator)
	if err != nil do return "Ice doesn’t find its own program."
	out, code := service_ask_admin({"/usr/bin/osascript", "-e", service_script(path, what, why)})
	// Whatever goes wrong inside is said on the output, so without one it was the dialog.
	return service_answer(out, code, code != 0)
}

// The shell of the administrator gets the path in single quotes, and AppleScript gets all of that in double ones.
service_script :: proc(path, what, why: string) -> string {
	quoted, _ := strings.replace_all(path, "'", `'\''`, context.temp_allocator)
	command := fmt.tprintf("'%s' service %s || true", quoted, what)
	command, _ = strings.replace_all(command, `\`, `\\`, context.temp_allocator)
	command, _ = strings.replace_all(command, `"`, `\"`, context.temp_allocator)
	return fmt.tprintf(`do shell script "%s" with prompt "%s" with administrator privileges`, command, why)
}

@(private = "file")
launchd_does :: proc(arguments: ..string) -> bool {
	command := make([dynamic]string, context.temp_allocator)
	append(&command, "/bin/launchctl")
	append(&command, ..arguments)
	out, code := program_output(command[:], time.Minute, 4 * 1024)
	delete(out)
	return code == 0
}

service_install_here :: proc(owner: string) -> (problem: string) {
	launchd_does("bootout", "system/" + LABEL)
	if !service_put_program(PROGRAM_FOLDER, library_path("libSDL3")) do return "Ice couldn’t be copied to " + PROGRAM_FOLDER + "."
	if !service_put_owner(owner != "" ? owner : "0") do return "Ice couldn’t write to " + SERVICE_FOLDER + "."
	if !service_write(DEFINITION, transmute([]u8)string(SERVICE_PLIST)) do return "Ice couldn’t write " + DEFINITION + "."
	launchd_does("enable", "system/" + LABEL)
	// One that was only just told to end can still be on its way out. launchd refuses a new one until then, and doesn't say
	// when it is over.
	for _ in 0 ..< 20 {
		if launchd_does("bootstrap", "system", DEFINITION) do return ""
		time.sleep(250 * time.Millisecond)
	}
	return "macOS didn’t start Ice’s service."
}

service_remove_here :: proc() -> (problem: string) {
	launchd_does("bootout", "system/" + LABEL)
	os.remove(DEFINITION)
	for folder in ([?]string{PROGRAM_FOLDER, SERVICE_FOLDER, SERVICE_RUN_FOLDER}) do os.remove_all(folder)
	if os.exists(DEFINITION) || os.exists(PROGRAM_FOLDER) || os.exists(SERVICE_FOLDER) do return "Some of Ice’s files are still there, in " + PROGRAM_FOLDER + " or " + SERVICE_FOLDER + "."
	return ""
}

// It changes nothing in the system that would stay.
service_clean :: proc() {}

// The file a library was loaded from, "" when it is a part of the program.
@(private = "file")
library_path :: proc(name: string) -> string {
	for i in 0 ..< _dyld_image_count() do if path := string(_dyld_get_image_name(i)); strings.has_prefix(file_name(path), name) do return path
	return ""
}

foreign import service_libc "system:System"

@(default_calling_convention = "c", private = "file")
foreign service_libc {
	_dyld_image_count :: proc() -> u32 ---
	_dyld_get_image_name :: proc(index: u32) -> cstring ---
}

memory_in_use :: proc() -> u64 {
	info: darwin.rusage_info_v0
	if darwin.proc_pid_rusage(posix.getpid(), .V0, &info) != 0 do return 0
	return info.ri_phys_footprint
}
