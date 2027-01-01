package ice

import "core:strings"
import "core:sync"
import "core:thread"
import sdl "vendor:sdl3"

// Ice goes on in the tray when its window is closed, and whoever opens it again wants that one. So the first Ice listens on
// a socket that only its own user can reach, and the second one knocks there and ends. Nothing is said.

Door :: struct {
	listener:  Cable_Listener,
	thread:    ^thread.Thread,
	user:      string, // owned
	wake_kind: u32,
	knocked:   bool, // atomic
}

@(private = "file")
door_path :: proc(folder: string) -> string {
	when ODIN_OS == .Windows do return strings.concatenate({`\\.\pipe\ice-odin-window-`, user_id()}, context.temp_allocator)
	else do return strings.concatenate({folder, "door"}, context.temp_allocator)
}

// nil when that can't be had. Then a second Ice opens a window of its own.
door_open :: proc(folder: string, wake_kind: u32) -> ^Door {
	d := new(Door)
	problem: string
	d.listener, problem = cable_listen(door_path(folder), user_id())
	if problem != "" { free(d); return nil }
	d.user, d.wake_kind = strings.clone(user_id()), wake_kind
	d.thread = thread.create_and_start_with_poly_data(d, proc(d: ^Door) {
		for {
			free_all(context.temp_allocator)
			socket, ok := cable_accept(&d.listener, d.user)
			if !ok do return
			cable_socket_free(&socket)
			sync.atomic_store(&d.knocked, true)
			if d.wake_kind == 0 do continue
			event := sdl.Event{type = sdl.EventType(d.wake_kind)}
			_ = sdl.PushEvent(&event)
		}
	})
	return d
}

door_close :: proc(d: ^Door) {
	if d == nil do return
	cable_listener_end(&d.listener)
	thread.join(d.thread)
	thread.destroy(d.thread)
	cable_listener_free(&d.listener)
	delete(d.user)
	free(d)
}

// Whether somebody knocked since the last time.
door_answer :: proc(d: ^Door) -> bool { return d != nil && sync.atomic_exchange(&d.knocked, false) }

// False when nobody listens.
door_knock :: proc(folder: string) -> bool {
	door_step_aside()
	socket, ok := cable_connect(door_path(folder), user_id())
	if ok do cable_socket_free(&socket)
	return ok
}
