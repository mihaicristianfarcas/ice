package ice

import "base:runtime"
import "core:encoding/endian"
import "core:sync"
import "core:thread"

// One end of the socket between the window and the service, the same for both. A message is its length and its bytes.
//
// Reading and writing have a thread each, so neither end ever waits for the other: whoever sends only leaves the message
// here. When the other side doesn't read, messages gather up to a limit, and `cable_send` says so.
//
// What the system has to do is in cable_posix.odin and cable_windows.odin: `cable_socket_read` and `cable_socket_write` (which may do less
// than was asked for), `cable_socket_end` (from any thread, ends both of them), `cable_socket_free`.

CABLE_WAITING_MAX :: 64 * 1024 * 1024 // bytes. The service's own limits come long before

Cable_Outlet :: struct {
	data:  rawptr,
	takes: proc(data: rawptr, cable: ^Cable, bytes: []u8) -> bool, // one message, on the reading thread. False ends it
	ends:  proc(data: rawptr, cable: ^Cable), // the last call, on the same thread. It may not free the cable
}

Cable :: struct {
	allocator: runtime.Allocator, // for messages, which are written down on one thread and freed on another
	stream:  Cable_Socket,
	outlet:  Cable_Outlet,
	reader:  ^thread.Thread,
	writer:  ^thread.Thread,
	mutex:   sync.Mutex,
	wakes:   sync.Sema,
	outbox:  [dynamic][]u8, // with their lengths in front, owned
	waiting: int, // bytes in it
	is_over: bool,
}

// Takes over the stream.
cable_open :: proc(stream: Cable_Socket, outlet: Cable_Outlet) -> ^Cable {
	l := new(Cable)
	l.allocator, l.stream, l.outlet = context.allocator, stream, outlet
	l.writer = thread.create_and_start_with_poly_data(l, cable_write)
	l.reader = thread.create_and_start_with_poly_data(l, cable_read)
	return l
}

// Nothing arrives and nothing leaves any more. From any thread, as often as one likes.
cable_end :: proc(l: ^Cable) {
	{
		sync.guard(&l.mutex)
		if l.is_over do return
		l.is_over = true
	}
	cable_socket_end(&l.stream)
	sync.sema_post(&l.wakes)
}

// Not from the outlet, which is called on a thread that this waits for.
cable_free :: proc(l: ^Cable) {
	cable_end(l)
	thread.join(l.reader)
	thread.join(l.writer)
	thread.destroy(l.reader)
	thread.destroy(l.writer)
	cable_socket_free(&l.stream)
	for bytes in l.outbox do delete(bytes)
	delete(l.outbox)
	free(l)
}

// Copies the message, and never waits. False when it is over. When the other side is so far behind that this can't be kept, it
// is over from then on.
cable_send :: proc(l: ^Cable, message: $T) -> bool {
	context.allocator = l.allocator
	bytes := make([dynamic]u8, 4)
	wire_put(&bytes, message)
	if len(bytes) - 4 > MESSAGE_MAX { delete(bytes); return false }
	endian.unchecked_put_u32le(bytes[:], u32(len(bytes) - 4))
	is_too_much: bool
	{
		sync.guard(&l.mutex)
		is_too_much = l.waiting + len(bytes) > CABLE_WAITING_MAX
		if !l.is_over && !is_too_much {
			append(&l.outbox, bytes[:])
			l.waiting += len(bytes)
		} else {
			delete(bytes)
			if l.is_over do return false
		}
	}
	if is_too_much { cable_end(l); return false }
	sync.sema_post(&l.wakes)
	return true
}

@(private = "file")
cable_write :: proc(l: ^Cable) {
	context.allocator = l.allocator
	for {
		sync.sema_wait(&l.wakes)
		bytes: []u8
		{
			sync.guard(&l.mutex)
			if l.is_over do return
			if len(l.outbox) == 0 do continue
			bytes = l.outbox[0]
			ordered_remove(&l.outbox, 0)
		}
		size := len(bytes)
		is_fine := true
		for rest := bytes; len(rest) > 0; {
			n := cable_socket_write(&l.stream, rest)
			if n <= 0 { is_fine = false; break }
			rest = rest[n:]
		}
		delete(bytes)
		sync.guard(&l.mutex)
		l.waiting -= size
		if !is_fine do break
	}
	// The reading thread notices, and says that it is over.
	cable_end(l)
}

@(private = "file")
cable_read :: proc(l: ^Cable) {
	context.allocator = l.allocator
	whole :: proc(l: ^Cable, to: []u8) -> bool {
		for rest := to; len(rest) > 0; {
			n := cable_socket_read(&l.stream, rest)
			if n <= 0 do return false
			rest = rest[n:]
		}
		return true
	}
	message: [dynamic]u8
	defer delete(message)
	for {
		free_all(context.temp_allocator)
		head: [4]u8
		if !whole(l, head[:]) do break
		size := int(endian.unchecked_get_u32le(head[:]))
		if size > MESSAGE_MAX do break
		// It grows with what really arrives. Somebody who only claims to send a lot doesn't get the memory for it.
		clear(&message)
		is_whole := true
		for len(message) < size {
			from := len(message)
			resize(&message, min(size, from + 256 * 1024))
			if !whole(l, message[from:]) { is_whole = false; break }
		}
		if !is_whole || !l.outlet.takes(l.outlet.data, l, message[:]) do break
		if cap(message) > 1024 * 1024 { delete(message); message = {} }
	}
	cable_end(l)
	l.outlet.ends(l.outlet.data, l)
}
