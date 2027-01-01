package ice

import "base:runtime"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import sdl "vendor:sdl3"

// The window's end of the cable. A thread connects, again and again with longer rests, and says hello. What arrives waits
// here until the main thread takes it. The service keeps each batch until the window says `Got_Batch`, so nothing is lost
// when either of them ends.
//
// While nobody is connected, what is sent is dropped. The service keeps the settings it was sent, and the window sends them
// again after each `Welcome`, which always is the first thing that comes.

LINK_RESTS := [?]time.Duration{250 * time.Millisecond, time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second}
LINK_WAITING_MAX :: 64 * 1024 * 1024 // bytes. The service sends far less before the first of it is confirmed

Link :: struct {
	allocator:    runtime.Allocator, // of the thread that opened it, which also takes what arrives
	path, user:   string, // owned
	wake_kind:    u32,
	thread:       ^thread.Thread,
	wakes:        sync.Sema,
	mutex:        sync.Mutex, // for the rest
	cable:        ^Cable,
	is_welcome:   bool, // the service has answered, and is of this version
	replies:      [dynamic]Reply,
	weight:       int,
	has_ended:    bool, // the cable
	is_over:      bool,
}

// `wake_kind` is the SDL event that says there is something to take, 0: none. `path` and `user` are only for tests: where
// the service listens, and who runs it.
link_open :: proc(wake_kind: u32, path := "", user := SERVICE_USER) -> ^Link {
	l := new(Link)
	l.allocator, l.wake_kind = context.allocator, wake_kind
	l.path, l.user = strings.clone(path != "" ? path : cable_path()), strings.clone(user)
	l.thread = thread.create_and_start_with_poly_data(l, link_run)
	return l
}

link_close :: proc(l: ^Link) {
	{
		sync.guard(&l.mutex)
		l.is_over = true
	}
	sync.sema_post(&l.wakes)
	thread.join(l.thread)
	thread.destroy(l.thread)
	for reply in l.replies { reply := reply; wire_free(&reply) }
	delete(l.replies)
	delete(l.path)
	delete(l.user)
	free(l)
}

link_is_connected :: proc(l: ^Link) -> bool {
	if l == nil do return false
	sync.guard(&l.mutex)
	return l.is_welcome && !l.has_ended
}

// Copies it.
link_send :: proc(l: ^Link, request: Request) {
	if l == nil do return
	sync.guard(&l.mutex)
	if l.is_welcome && !l.has_ended do cable_send(l.cable, request)
}

// The caller owns them (`wire_free`), and the list.
link_take :: proc(l: ^Link) -> [dynamic]Reply {
	if l == nil do return nil
	sync.guard(&l.mutex)
	taken := l.replies
	l.replies, l.weight = {}, 0
	return taken
}

// After a change here that only the service can tell of, like a fresh installation. Otherwise it takes until the next try.
link_try_now :: proc(l: ^Link) { if l != nil do sync.sema_post(&l.wakes) }

@(private = "file")
link_run :: proc(l: ^Link) {
	context.allocator = l.allocator
	rest := 0
	for {
		free_all(context.temp_allocator)
		{
			// Said during the rest, its knock is used up by now.
			sync.guard(&l.mutex)
			if l.is_over do return
		}
		if socket, ok := cable_connect(l.path, l.user); ok {
			cable: ^Cable
			{
				// The cable's own threads have to wait until it is written down here. One that ends at once would be missed.
				sync.guard(&l.mutex)
				cable = cable_open(socket, {l, link_takes, link_ends})
				l.cable, l.has_ended = cable, false
			}
			cable_send(cable, Request(Say_Hello{SERVICE_VERSION}))
			was_welcome := false
			for {
				// It looks before it waits: the rest between two tries may have used up the wake that said it is over.
				{
					sync.guard(&l.mutex)
					was_welcome ||= l.is_welcome
					if l.has_ended || l.is_over do break
				}
				sync.sema_wait(&l.wakes)
			}
			{
				sync.guard(&l.mutex)
				l.cable, l.is_welcome = nil, false
			}
			cable_free(cable)
			link_knock(l)
			// One that worked is tried again soon: the service may just have been updated.
			if was_welcome do rest = 0
		}
		{
			sync.guard(&l.mutex)
			if l.is_over do return
		}
		sync.sema_wait_with_timeout(&l.wakes, LINK_RESTS[min(rest, len(LINK_RESTS) - 1)])
		rest += 1
	}
}

@(private = "file")
link_takes :: proc(data: rawptr, cable: ^Cable, bytes: []u8) -> bool {
	l := cast(^Link)data
	reply, ok := wire_take(Reply, bytes)
	if !ok do return false
	// Whose network it is doesn't travel: both have the same table.
	if batch, is_batch := reply.(Batch); is_batch do for event in batch.events do if f, is_flow := event.(^Flow); is_flow do f.owner = owner_of(f.remote)
	is_first: bool
	{
		sync.guard(&l.mutex)
		welcome, is_welcome := reply.(Welcome)
		// Nothing counts before both know that they mean the same by it.
		if is_welcome && welcome.version != SERVICE_VERSION || !is_welcome && !l.is_welcome { wire_free(&reply); return false }
		// A main thread that takes nothing for this long is stuck. The service keeps the rest.
		if l.weight + len(bytes) > LINK_WAITING_MAX { wire_free(&reply); return false }
		if is_welcome do l.is_welcome = true
		is_first = len(l.replies) == 0
		l.weight += len(bytes)
		append(&l.replies, reply)
	}
	if is_first do link_knock(l)
	return true
}

@(private = "file")
link_ends :: proc(data: rawptr, cable: ^Cable) {
	l := cast(^Link)data
	{
		sync.guard(&l.mutex)
		l.has_ended = true
	}
	sync.sema_post(&l.wakes)
}

@(private = "file")
link_knock :: proc(l: ^Link) {
	if l.wake_kind == 0 do return
	event := sdl.Event{type = sdl.EventType(l.wake_kind)}
	_ = sdl.PushEvent(&event)
}
