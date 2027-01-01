#+build darwin, linux
package ice

import "core:os"
import "core:strings"
import "core:sys/posix"

// The signals that ask a program to end are only read by whoever waits for them, and by no other thread.
service_expect_end :: proc() {
	ends := service_end_signals()
	posix.pthread_sigmask(.BLOCK, &ends, nil)
	// A cable that breaks while something is written to it is an answer, and no reason to end.
	posix.signal(.SIGPIPE, auto_cast posix.SIG_IGN)
}

service_wait_for_end :: proc() {
	ends := service_end_signals()
	which: posix.Signal
	for posix.sigwait(&ends, &which) == .EINTR {}
}

@(private = "file")
service_end_signals :: proc() -> (ends: posix.sigset_t) {
	posix.sigemptyset(&ends)
	posix.sigaddset(&ends, .SIGTERM)
	posix.sigaddset(&ends, .SIGINT)
	posix.sigaddset(&ends, .SIGHUP)
	return
}

// Whoever asked for it with sudo or pkexec, "" when it was neither.
service_asker :: proc() -> string {
	for name in ([?]string{"PKEXEC_UID", "SUDO_UID"}) do if id := os.get_env(name, context.temp_allocator); id != "" do return id
	return ""
}

// Runs the service where it was installed.
service_run :: proc() -> int {
	owner, err := os.read_entire_file(SERVICE_FOLDER + "/owner", context.temp_allocator)
	if err != nil {
		os.write_string(os.stderr, "Ice’s service isn’t installed. Turn it on in Ice’s window.\n")
		return 1
	}
	service_public_folder(SERVICE_RUN_FOLDER)
	return service_serve({owner = strings.trim_space(string(owner)), folder = SERVICE_FOLDER, path = cable_path()})
}

// Everybody may look into it, and only root writes.
service_public_folder :: proc(path: string) -> bool {
	name := strings.clone_to_cstring(path, context.temp_allocator)
	mode := posix.mode_t{.IRUSR, .IWUSR, .IXUSR, .IRGRP, .IXGRP, .IROTH, .IXOTH}
	posix.mkdir(name, mode)
	info: posix.stat_t
	// Somebody else's folder, or a link that leads elsewhere, is no place for what runs with every right.
	if posix.lstat(name, &info) != .OK || !posix.S_ISDIR(info.st_mode) || info.st_uid != posix.geteuid() do return false
	return posix.chmod(name, mode) == .OK
}

// What both installers put where only root can write: the program, the library it draws with (which it is linked to, though
// a service draws nothing), and its version.
service_put_program :: proc(folder, library: string) -> bool {
	service_public_folder(folder) or_return
	path := os.get_executable_path(context.temp_allocator) or_else ""
	service_copy(path, strings.concatenate({folder, "/ice"}, context.temp_allocator)) or_return
	if library != "" do service_copy(library, strings.concatenate({folder, "/", file_name(library)}, context.temp_allocator)) or_return
	return service_write(strings.concatenate({folder, "/version"}, context.temp_allocator), transmute([]u8)service_version())
}

service_put_owner :: proc(owner: string) -> bool {
	for c in owner do if c < '0' || c > '9' do return false
	return owner != "" && service_folder_make(SERVICE_FOLDER) && file_replace(SERVICE_FOLDER + "/owner", transmute([]u8)owner)
}

service_presence_of :: proc(definition, folder: string) -> Service_Presence {
	if !os.exists(definition) || !os.exists(strings.concatenate({folder, "/ice"}, context.temp_allocator)) do return .Missing
	version, _ := os.read_entire_file(strings.concatenate({folder, "/version"}, context.temp_allocator), context.temp_allocator)
	if string(version) != service_version() do return .Old
	// It is there for as long as the service runs.
	return os.exists(cable_path()) ? .Running : .Stopped
}
