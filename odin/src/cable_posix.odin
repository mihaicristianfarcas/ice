#+build darwin, linux
package ice

import "core:c"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

// The cable on macOS and Linux: a socket in a folder that only root can write to. The socket belongs to the reader who
// installed the service, so nobody else gets as far as opening it, and the system says who did. The window asks the same
// about the service: whoever isn't root could only be pretending.

Cable_Socket :: struct { fd: posix.FD }
Cable_Listener :: struct { fd: posix.FD, path: string, wakes: [2]posix.FD } // a pipe, to end the waiting

SERVICE_USER :: "0" // root

@(private = "file")
cable_socket_make :: proc(path: string) -> (fd: posix.FD, address: posix.sockaddr_un, ok: bool) {
	address.sun_family = .UNIX
	if len(path) >= len(address.sun_path) do return -1, {}, false
	copy(address.sun_path[:], (transmute([]c.char)path))
	fd = posix.socket(.UNIX, .STREAM)
	if fd == -1 do return
	posix.fcntl(fd, .SETFD, i32(posix.FD_CLOEXEC))
	cable_socket_quiet(fd)
	return fd, address, true
}

// The folder has to be there. `owner` is who may talk to the service.
cable_listen :: proc(path: string, owner: string) -> (l: Cable_Listener, problem: string) {
	name := strings.clone_to_cstring(path, context.temp_allocator)
	// One from before a crash. Only this service can make files here.
	posix.unlink(name)
	fd, address, ok := cable_socket_make(path)
	if !ok do return {}, "Ice’s service couldn’t open its socket."
	// Nobody gets through before `listen`, so the permissions are in place in time. A umask would do it in one step, but it is
	// the whole program's, and a folder that another thread makes in that moment couldn't be entered.
	bound := posix.bind(fd, cast(^posix.sockaddr)&address, size_of(address))
	if bound == .OK do bound = posix.chmod(name, {.IRUSR, .IWUSR})
	number, is_number := strconv.parse_uint(owner, 10)
	if bound != .OK || !is_number || u32(number) != u32(posix.geteuid()) && posix.chown(name, posix.uid_t(number), ~posix.gid_t(0)) != .OK || posix.listen(fd, 8) != .OK || posix.pipe(&l.wakes) != .OK {
		posix.close(fd)
		return {}, "Ice’s service couldn’t open its socket."
	}
	for w in l.wakes do posix.fcntl(w, .SETFD, i32(posix.FD_CLOEXEC))
	l.fd, l.path = fd, strings.clone(path)
	return l, ""
}

// Waits for the next one that may talk to the service. `ok` is false when the listening has ended.
cable_accept :: proc(l: ^Cable_Listener, owner: string) -> (s: Cable_Socket, ok: bool) {
	for {
		waits := [2]posix.pollfd{{fd = l.fd, events = {.IN}}, {fd = l.wakes[0], events = {.IN}}}
		if posix.poll(raw_data(waits[:]), 2, -1) < 0 {
			if posix.errno() == .EINTR do continue
			return
		}
		if waits[1].revents != {} do return
		fd := posix.accept(l.fd, nil, nil)
		if fd == -1 {
			// Gone again already, or too many files are open. Then the ones that are have to be closed first.
			if posix.errno() == .EMFILE || posix.errno() == .ENFILE do time.sleep(100 * time.Millisecond)
			continue
		}
		posix.fcntl(fd, .SETFD, i32(posix.FD_CLOEXEC))
		cable_socket_quiet(fd)
		if user, known := cable_socket_user(fd); !known || fmt.tprint(user) != owner { posix.close(fd); continue }
		return {fd}, true
	}
}

// Ends `cable_accept`, from any thread.
cable_listener_end :: proc(l: ^Cable_Listener) {
	byte: [1]u8
	posix.write(l.wakes[1], raw_data(byte[:]), 1)
}

cable_listener_free :: proc(l: ^Cable_Listener) {
	posix.close(l.fd)
	for w in l.wakes do posix.close(w)
	posix.unlink(strings.clone_to_cstring(l.path, context.temp_allocator))
	delete(l.path)
	l^ = {}
}

// `user` is who the service has to be. `is_there`: something answers, or used to.
cable_connect :: proc(path: string, user: string = SERVICE_USER) -> (s: Cable_Socket, ok: bool) {
	fd, address, made := cable_socket_make(path)
	if !made do return
	if posix.connect(fd, cast(^posix.sockaddr)&address, size_of(address)) == .OK {
		if who, known := cable_socket_user(fd); known && fmt.tprint(who) == user do return {fd}, true
	}
	posix.close(fd)
	return
}

cable_socket_read :: proc(s: ^Cable_Socket, to: []u8) -> int {
	for {
		n := posix.read(s.fd, raw_data(to), len(to))
		if n < 0 && posix.errno() == .EINTR do continue
		return int(n)
	}
}

cable_socket_write :: proc(s: ^Cable_Socket, bytes: []u8) -> int {
	for {
		n := posix.send(s.fd, raw_data(bytes), len(bytes), {.NOSIGNAL})
		if n < 0 && posix.errno() == .EINTR do continue
		return int(n)
	}
}

cable_socket_end :: proc(s: ^Cable_Socket) { posix.shutdown(s.fd, .RDWR) }
cable_socket_free :: proc(s: ^Cable_Socket) { posix.close(s.fd); s.fd = -1 }

// Where the service listens.
cable_path :: proc() -> string {
	when ODIN_OS == .Darwin do return "/var/run/ice-odin/line"
	else do return "/run/ice-odin/line"
}

door_step_aside :: proc() {}

// Whoever runs this, as the service knows them.
user_id :: proc() -> string { return fmt.tprint(u32(posix.getuid())) }

user_is_admin :: proc() -> bool { return posix.geteuid() == 0 }

// For its owner alone, whoever that is now.
service_folder_make :: proc(path: string) -> bool {
	name := strings.clone_to_cstring(path, context.temp_allocator)
	posix.mkdir(name, {.IRUSR, .IWUSR, .IXUSR})
	return os.is_dir(path) && posix.chmod(name, {.IRUSR, .IWUSR, .IXUSR}) == .OK
}
