#+build darwin, linux
package ice

import "core:net"
import "core:strings"
import "core:sys/posix"

// The little that `core:net` doesn't have for sockets that never wait.

Socket_Step :: enum u8 { Done, Waits, Failed }

// The socket doesn't block, so this is only the beginning.
socket_connect :: proc(socket: net.TCP_Socket, to: net.Endpoint) -> Socket_Step {
	result: posix.result
	switch a in to.address {
	case net.IP4_Address:
		place := posix.sockaddr_in{sin_family = .INET, sin_port = posix.in_port_t(u16(to.port)), sin_addr = {s_addr = transmute(posix.in_addr_t)a}}
		when ODIN_OS == .Darwin do place.sin_len = size_of(place)
		result = posix.connect(posix.FD(socket), cast(^posix.sockaddr)&place, size_of(place))
	case net.IP6_Address:
		place := posix.sockaddr_in6{sin6_family = .INET6, sin6_port = posix.in_port_t(u16(to.port)), sin6_addr = {s6_addr = transmute([16]u8)a}}
		when ODIN_OS == .Darwin do place.sin6_len = size_of(place)
		result = posix.connect(posix.FD(socket), cast(^posix.sockaddr)&place, size_of(place))
	}
	if result == .OK do return .Done
	#partial switch posix.errno() {
	case .EINPROGRESS, .EINTR: return .Waits
	}
	return .Failed
}

// After a connection that was begun: whether it came about.
socket_is_fine :: proc(socket: net.TCP_Socket) -> bool {
	error: i32
	size := posix.socklen_t(size_of(error))
	return posix.getsockopt(posix.FD(socket), posix.SOL_SOCKET, .ERROR, &error, &size) == .OK && error == 0
}

socket_keep_to_ice :: proc(socket: net.TCP_Socket) { _ = posix.fcntl(posix.FD(socket), .SETFD, i32(posix.FD_CLOEXEC)) }

Socket_Wait :: struct { socket: net.Socket, reads, writes: bool }

// Waits until one of them is ready, for at most this many milliseconds, or for good with -1. `reads` and `writes` then say
// what is possible.
sockets_wait :: proc(waits: []Socket_Wait, milliseconds: int) {
	list := make([]posix.pollfd, len(waits), context.temp_allocator)
	for w, i in waits {
		list[i].fd = posix.FD(w.socket)
		if w.reads do list[i].events += {.IN}
		if w.writes do list[i].events += {.OUT}
	}
	n := posix.poll(raw_data(list), posix.nfds_t(len(list)), i32(milliseconds))
	for &w, i in waits {
		got := n > 0 ? list[i].revents : {}
		// Whatever is wrong with it shows as soon as it is used.
		is_wrong := got & {.HUP, .ERR, .NVAL} != {}
		w.reads, w.writes = w.reads && (.IN in got || is_wrong), w.writes && (.OUT in got || is_wrong)
	}
}

// Ends the waiting from another thread.
Waker :: struct { inner, outer: posix.FD }

waker_make :: proc() -> (w: Waker, ok: bool) {
	ends: [2]posix.FD
	if posix.pipe(&ends) != .OK do return
	for end in ends {
		_ = posix.fcntl(end, .SETFD, i32(posix.FD_CLOEXEC))
		_ = posix.fcntl(end, .SETFL, posix.O_Flags{.NONBLOCK})
	}
	return {ends[0], ends[1]}, true
}
waker_free :: proc(w: Waker) { posix.close(w.inner); posix.close(w.outer) }
waker_socket :: proc(w: Waker) -> net.Socket { return net.Socket(w.inner) }
waker_ring :: proc(w: Waker) { b := [1]u8{1}; _ = posix.write(w.outer, raw_data(b[:]), 1) } // a full pipe rings already
waker_hush :: proc(w: Waker) {
	b: [64]u8
	for posix.read(w.inner, raw_data(b[:]), len(b)) == len(b) {}
}

// Two for each connection, and most systems only allow a program 256 or 1,024 to begin with.
sockets_allow :: proc(count: int) {
	limit: posix.rlimit
	if posix.getrlimit(.NOFILE, &limit) != .OK || limit.rlim_cur >= posix.rlim_t(count) do return
	limit.rlim_cur = min(posix.rlim_t(count), limit.rlim_max)
	_ = posix.setrlimit(.NOFILE, &limit)
}

// Every address of a name, as the system finds them for all programs, in the order it prefers. This may take half a minute.
addresses_find :: proc(name: string, port: int, allocator := context.allocator) -> []net.Endpoint {
	hints := posix.addrinfo{ai_family = .UNSPEC, ai_socktype = .STREAM}
	found: ^posix.addrinfo
	if posix.getaddrinfo(strings.clone_to_cstring(name, context.temp_allocator), nil, &hints, &found) != nil do return nil
	defer posix.freeaddrinfo(found)
	list := make([dynamic]net.Endpoint, allocator)
	for at := found; at != nil && len(list) < ADDRESSES_MAX; at = at.ai_next do #partial switch at.ai_family {
	case .INET: append(&list, net.Endpoint{transmute(net.IP4_Address)(cast(^posix.sockaddr_in)at.ai_addr).sin_addr.s_addr, port})
	case .INET6: append(&list, net.Endpoint{transmute(net.IP6_Address)(cast(^posix.sockaddr_in6)at.ai_addr).sin6_addr.s6_addr, port})
	}
	return list[:]
}
