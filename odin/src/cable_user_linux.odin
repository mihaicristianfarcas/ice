package ice

import "core:sys/posix"

// The kernel notes who opened the other end, when it is opened.
cable_socket_user :: proc(fd: posix.FD) -> (user: u32, ok: bool) {
	SO_PEERCRED :: 17
	who: struct { pid, uid, gid: u32 }
	size := posix.socklen_t(size_of(who))
	if posix.getsockopt(fd, posix.SOL_SOCKET, posix.Sock_Option(SO_PEERCRED), &who, &size) != .OK || size != size_of(who) do return
	return who.uid, true
}

cable_socket_quiet :: proc(fd: posix.FD) {} // `NOSIGNAL` with each write is enough here
