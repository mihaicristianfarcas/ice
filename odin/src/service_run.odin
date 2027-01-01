package ice

import "core:fmt"
import "core:os"
import "core:strings"
import "core:time"

// `ice service …`, the program without a window: the service itself, and the few things that need an administrator.
//
//   ice service                 runs until the system stops it. Only the system starts it like this
//   ice service --install       sets it up for whoever asked (sudo, pkexec), or for `--owner`
//   ice service --remove        takes all of it away
//   ice service --clean         puts back what a service that crashed left in the firewall
//   ice service --owner 1000 --folder /tmp/x --line /tmp/x/line      runs it somewhere else, for tests
//
// Installing copies the program to a place where only an administrator can write, because it will run with every right
// there is. So an update of Ice has to update the service as well: `service_presence` says Old until then.

Service_Presence :: enum u8 { Missing, Stopped, Old, Running, Unsupported }

SERVICE_SAYS_DONE :: "Done"
@(private = "file")
PATIENCE :: 5 * time.Minute // somebody has to find their password

// The result is the exit code.
service_main :: proc(arguments: []string) -> int {
	owner, folder, path: string
	does := ""
	for i := 0; i < len(arguments); i += 1 {
		has_next := i + 1 < len(arguments)
		switch arguments[i] {
		case "--install", "--remove", "--clean": does = arguments[i]
		case "--owner": if has_next { i += 1; owner = arguments[i] }
		case "--folder": if has_next { i += 1; folder = arguments[i] }
		case "--line": if has_next { i += 1; path = arguments[i] }
		case: fmt.eprintln("ice service: unknown option", arguments[i]); return 2
		}
	}
	switch does {
	case "--clean":
		service_clean()
		return 0
	case "--install", "--remove":
		problem := "This takes an administrator."
		if user_is_admin() {
			if owner == "" do owner = service_asker()
			problem = does == "--install" ? service_install_here(owner) : service_remove_here()
		}
		fmt.println(problem == "" ? SERVICE_SAYS_DONE : problem)
		return problem == "" ? 0 : 1
	}
	if folder != "" && path != "" do return service_serve({owner = owner != "" ? owner : user_id(), folder = folder, path = path})
	return service_run()
}

// What `service_run` of each system leads to, once it is up to this process when to stop.
service_serve :: proc(options: Server_Options) -> int {
	options := options
	options.system, options.readers = system_filter(), filter_readers()
	service_expect_end()
	server, problem := server_start(options)
	if problem != "" { fmt.eprintln(problem); return 1 }
	service_wait_for_end()
	server_stop(server)
	return 0
}

// The version of the installed one, which says when an update is due.
service_version :: proc() -> string { return fmt.tprintf("%s, %d", VERSION, SERVICE_VERSION) }

// Reads what a copy of Ice said that ran as an administrator. `is_refused` is the system's word for a password that wasn't
// given.
service_answer :: proc(out: string, code: int, is_refused: bool) -> (problem: string) {
	text := strings.trim_space(out)
	if text == SERVICE_SAYS_DONE do return ""
	if is_refused do return "The password wasn’t given, so nothing has changed."
	if text != "" do return strings.clone(text, context.temp_allocator)
	return "This system didn’t let Ice do that, so nothing has changed."
}

service_ask_admin :: proc(command: []string) -> (out: string, code: int) {
	bytes: [dynamic]u8
	bytes, code = program_output(command, PATIENCE, 16 * 1024)
	defer delete(bytes)
	return strings.clone(string(bytes[:]), context.temp_allocator), code
}

// Copies a file in one step, readable for everybody and writable for whoever runs this.
service_copy :: proc(from, to: string) -> bool {
	bytes, err := os.read_entire_file(from, context.temp_allocator)
	if err != nil do return false
	return service_write(to, bytes, true)
}

service_write :: proc(path: string, bytes: []u8, is_program := false) -> bool {
	fresh := strings.concatenate({path, ".new"}, context.temp_allocator)
	os.remove(fresh)
	mode := os.Permissions{.Read_User, .Write_User, .Read_Group, .Read_Other}
	if is_program do mode += {.Execute_User, .Execute_Group, .Execute_Other}
	file, err := os.open(fresh, {.Write, .Create, .Excl}, mode)
	if err != nil do return false
	n, write_err := os.write(file, bytes)
	sync_err := os.sync(file)
	os.close(file)
	if write_err != nil || sync_err != nil || n != len(bytes) { os.remove(fresh); return false }
	// Whoever runs this may have asked for less.
	os.chmod(fresh, mode)
	return os.rename(fresh, path) == nil
}
