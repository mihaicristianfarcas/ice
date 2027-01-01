package ice

import "core:net"
import "core:strings"
import win "core:sys/windows"

// The little that `core:net` doesn't have for sockets that never wait.

Socket_Step :: enum u8 { Done, Waits, Failed }

socket_connect :: proc(socket: net.TCP_Socket, to: net.Endpoint) -> Socket_Step {
	place: win.SOCKADDR_STORAGE_LH
	size: win.c_int
	switch a in to.address {
	case net.IP4_Address:
		(cast(^win.sockaddr_in)&place)^ = {sin_family = u16(win.AF_INET), sin_port = u16be(to.port), sin_addr = transmute(win.in_addr)a}
		size = size_of(win.sockaddr_in)
	case net.IP6_Address:
		(cast(^win.sockaddr_in6)&place)^ = {sin6_family = u16(win.AF_INET6), sin6_port = u16be(to.port), sin6_addr = transmute(win.in6_addr)a}
		size = size_of(win.sockaddr_in6)
	}
	if win.connect(win.SOCKET(socket), &place, size) == 0 do return .Done
	return win.WSAGetLastError() == win.WSAEWOULDBLOCK ? .Waits : .Failed
}

socket_is_fine :: proc(socket: net.TCP_Socket) -> bool {
	error, size: win.c_int
	size = size_of(error)
	return win.getsockopt(win.SOCKET(socket), win.SOL_SOCKET, win.SO_ERROR, cast(^win.c_char)&error, &size) == 0 && error == 0
}

socket_keep_to_ice :: proc(socket: net.TCP_Socket) { win.SetHandleInformation(win.HANDLE(uintptr(socket)), win.HANDLE_FLAG_INHERIT, 0) }

Socket_Wait :: struct { socket: net.Socket, reads, writes: bool }

sockets_wait :: proc(waits: []Socket_Wait, milliseconds: int) {
	list := make([]win.WSA_POLLFD, len(waits), context.temp_allocator)
	for w, i in waits {
		list[i].fd = win.SOCKET(w.socket)
		if w.reads do list[i].events |= win.POLLRDNORM
		if w.writes do list[i].events |= win.POLLWRNORM
	}
	n := win.WSAPoll(raw_data(list), win.c_ulong(len(list)), win.c_int(milliseconds))
	for &w, i in waits {
		got := n > 0 ? list[i].revents : 0
		is_wrong := got & (win.POLLHUP | win.POLLERR | win.POLLNVAL) != 0
		w.reads, w.writes = w.reads && (got & win.POLLRDNORM != 0 || is_wrong), w.writes && (got & win.POLLWRNORM != 0 || is_wrong)
	}
}

// Windows can only wait for sockets. So this is one that talks to itself, and what a stranger sends to it only wakes Ice up.
Waker :: struct { socket: net.UDP_Socket, place: net.Endpoint }

waker_make :: proc() -> (w: Waker, ok: bool) {
	socket, err := net.make_bound_udp_socket(net.IP4_Loopback, 0)
	if err != nil do return
	place, err2 := net.bound_endpoint(socket)
	if err2 != nil || net.set_blocking(socket, false) != nil {
		net.close(socket)
		return
	}
	return {socket, place}, true
}
waker_free :: proc(w: Waker) { net.close(w.socket) }
waker_socket :: proc(w: Waker) -> net.Socket { return net.Socket(w.socket) }
waker_ring :: proc(w: Waker) { b := [1]u8{1}; _, _ = net.send_udp(w.socket, b[:], w.place) }
waker_hush :: proc(w: Waker) {
	b: [64]u8
	for {
		n, _, err := net.recv_udp(w.socket, b[:])
		if n <= 0 || err != nil do return
	}
}

sockets_allow :: proc(count: int) {} // Windows has no such limit

addresses_find :: proc(name: string, port: int, allocator := context.allocator) -> []net.Endpoint {
	hints := win.ADDRINFOA{ai_family = win.AF_UNSPEC, ai_socktype = win.SOCK_STREAM}
	found: ^win.ADDRINFOA
	if win.getaddrinfo(strings.clone_to_cstring(name, context.temp_allocator), nil, &hints, &found) != 0 do return nil
	defer win.freeaddrinfo(found)
	list := make([dynamic]net.Endpoint, allocator)
	for at := found; at != nil && len(list) < ADDRESSES_MAX; at = at.ai_next do switch at.ai_family {
	case win.AF_INET: append(&list, net.Endpoint{transmute(net.IP4_Address)(cast(^win.sockaddr_in)at.ai_addr).sin_addr, port})
	case win.AF_INET6: append(&list, net.Endpoint{transmute(net.IP6_Address)(cast(^win.sockaddr_in6)at.ai_addr).sin6_addr, port})
	}
	return list[:]
}
