package ice

import "core:c"
import "core:sys/posix"

foreign import cable_libc "system:System"

@(default_calling_convention = "c", private = "file")
foreign cable_libc { getpeereid :: proc(fd: posix.FD, user, group: ^u32) -> c.int --- }

// The kernel notes who opened the other end, when it is opened.
cable_socket_user :: proc(fd: posix.FD) -> (user: u32, ok: bool) {
	group: u32
	ok = getpeereid(fd, &user, &group) == 0
	return
}

// Writing to a cable whose other end is gone is an answer, not a reason to end the program.
cable_socket_quiet :: proc(fd: posix.FD) {
	SO_NOSIGPIPE :: 0x1022
	on := c.int(1)
	posix.setsockopt(fd, posix.SOL_SOCKET, posix.Sock_Option(SO_NOSIGPIPE), &on, size_of(on))
}
