package ice

import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// The service and the window's end of the cable, over a real socket in a folder of their own. The system's part of the filter
// is played: what the test wants to happen is done on the filter's thread, where a system would do it.

@(private = "file")
Played :: struct { mutex: sync.Mutex, wakes: sync.Sema, todo: [dynamic]proc(h: ^Filter_Host), cuts, resumes: int }

@(private = "file")
played: ^Played // the tests that use it take turns

@(private = "file")
turn: sync.Mutex

@(private = "file")
played_system :: proc() -> System_Filter {
	return {
		opens = proc(h: ^Filter_Host) -> (Abilities, string) { return {.Block, .Block_Sites, .Ask_First, .Names, .Amounts}, "" },
		waits = proc(h: ^Filter_Host, seconds: f64) {
			if seconds < 0 do sync.sema_wait(&played.wakes)
			else do sync.sema_wait_with_timeout(&played.wakes, time.Duration(seconds * 1e9))
			todo: [dynamic]proc(h: ^Filter_Host)
			{
				sync.guard(&played.mutex)
				todo, played.todo = played.todo, {}
			}
			for does in todo do does(h)
			delete(todo)
		},
		wakes = proc(h: ^Filter_Host) { sync.sema_post(&played.wakes) },
		changes = proc(h: ^Filter_Host) -> string { return "" },
		resumes = proc(h: ^Filter_Host, id: u64, verdict: Open_Verdict, is_read: bool) { sync.atomic_add(&played.resumes, 1) },
		lets_go = proc(h: ^Filter_Host, id: u64) {},
		cuts = proc(h: ^Filter_Host, id: u64) { sync.atomic_add(&played.cuts, 1) },
		closes = proc(h: ^Filter_Host) {},
	}
}

@(private = "file")
does :: proc(what: proc(h: ^Filter_Host)) {
	{
		sync.guard(&played.mutex)
		append(&played.todo, what)
	}
	sync.sema_post(&played.wakes)
}

@(private = "file")
opens_one :: proc(h: ^Filter_Host, id: u64, last: u8) {
	p := Program{name = "curl", path = "/usr/bin/curl", pid = 7}
	filter_open(h.filter, {id = id, program = &p, local = address_v4(192, 168, 1, 2), local_port = 50_000, remote = address_v4(203, 0, 113, last), remote_port = 443}, host_clock(), now_moment())
}

@(private = "file")
Stage :: struct { folder, path: string, server: ^Server }

@(private = "file")
stage_make :: proc(t: ^testing.T) -> (s: Stage) {
	sync.lock(&turn)
	played = new(Played)
	context.random_generator = rand.default_random_generator()
	base := os.get_env("TMPDIR", context.temp_allocator)
	if base == "" do base = os.get_env("TEMP", context.temp_allocator)
	if base == "" do base = "/tmp"
	s.folder = fmt.aprintf("%s/ice-service-%x", strings.trim_right(base, "/\\"), rand.uint32())
	s.path = ODIN_OS == .Windows ? fmt.aprintf(`\\.\pipe\ice-odin-test-%x`, rand.uint32()) : fmt.aprintf("/tmp/ice-line-%x", rand.uint32()) // a socket's path can't be long
	stage_start(t, &s)
	return
}

@(private = "file")
stage_start :: proc(t: ^testing.T, s: ^Stage) {
	problem: string
	s.server, problem = server_start({owner = user_id(), folder = s.folder, path = s.path, system = played_system(), readers = filter_readers_for_tests()})
	testing.expect_value(t, problem, "")
}

@(private = "file")
stage_free :: proc(s: ^Stage) {
	server_stop(s.server)
	os.remove_all(s.folder)
	delete(s.folder)
	delete(s.path)
	delete(played.todo)
	free(played)
	sync.unlock(&turn)
}

// What arrived at a window so far.
@(private = "file")
Seat :: struct { link: ^Link, replies: [dynamic]Reply, confirms: bool }

@(private = "file")
seat_make :: proc(s: ^Stage) -> ^Seat { return new_clone(Seat{link = link_open(0, s.path, user_id()), confirms = true}) }

@(private = "file")
seat_free :: proc(w: ^Seat) {
	link_close(w.link)
	for &r in w.replies do wire_free(&r)
	delete(w.replies)
	free(w)
}

// The first one of this kind that hasn't been asked for yet. There is nothing to wait on in a test like this, so it looks
// again every few milliseconds, for ten seconds at most.
@(private = "file")
next :: proc(t: ^testing.T, w: ^Seat, $T: typeid, longest := 10 * time.Second, loc := #caller_location) -> (found: T, ok: bool) {
	started := time.tick_now()
	for {
		taken := link_take(w.link)
		for r in taken {
			append(&w.replies, r)
			if b, is_batch := r.(Batch); is_batch && w.confirms do link_send(w.link, Got_Batch{b.number})
		}
		delete(taken)
		for r, i in w.replies do if v, is_it := r.(T); is_it {
			ordered_remove(&w.replies, i)
			return v, true
		}
		if time.tick_since(started) > longest do break
		time.sleep(3 * time.Millisecond)
	}
	if longest > time.Second do testing.expect(t, false, "nothing came", loc = loc)
	return
}

@(private = "file")
next_flow :: proc(t: ^testing.T, w: ^Seat, id: u64, loc := #caller_location) -> bool {
	for {
		b := next(t, w, Batch, loc = loc) or_return
		defer wire_free(&b)
		for event in b.events do if event_flow(event) == id do return true
	}
}

@(test)
a_window_hears_what_happens_and_its_rules_hold_at_once_and_after_a_restart :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	w := seat_make(&s)
	defer seat_free(w)
	welcome, _ := next(t, w, Welcome)
	testing.expect(t, welcome.version == SERVICE_VERSION && welcome.started > 0)
	does(proc(h: ^Filter_Host) { opens_one(h, 1, 1) })
	testing.expect(t, next_flow(t, w, 1))
	link_send(w.link, Set_Firewall{{mode = .Rules, rules = {{id = 5, name = "Not there", is_on = true, action = .Block, address = "203.0.113.1"}}}})
	for {
		status := next(t, w, Service_Status) or_break
		defer wire_free(&status)
		if status.mode == .Rules && status.blocked == 1 { testing.expect(t, status.is_filtering && status.problem == ""); break }
	}
	testing.expect_value(t, sync.atomic_load(&played.cuts), 1)

	server_stop(s.server)
	stage_start(t, &s)
	// The first service may have said it twice, before and after its filter was there.
	for {
		again := next(t, w, Welcome) or_break
		if again.started != welcome.started do break
	}
	// Nobody has sent the rules again.
	does(proc(h: ^Filter_Host) { opens_one(h, 2, 1) })
	for {
		b := next(t, w, Batch) or_break
		defer wire_free(&b)
		is_it := false
		for event in b.events do if f, ok := event.(^Flow); ok && f.id == 2 { is_it = true; testing.expect(t, f.state == .Blocked && f.blocked_by == "Not there") }
		if is_it do break
	}
}

@(test)
a_question_reaches_the_window_and_its_answer_the_connection :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	w := seat_make(&s)
	defer seat_free(w)
	next(t, w, Welcome)
	link_send(w.link, Set_Firewall{{mode = .Ask}})
	for {
		status := next(t, w, Service_Status) or_break
		defer wire_free(&status)
		if status.mode == .Ask do break
	}
	time.sleep(20 * time.Millisecond)
	does(proc(h: ^Filter_Host) { opens_one(h, 9, 9) })
	ask, _ := next(t, w, Ask)
	testing.expect(t, ask.flow == 9 && ask.program != nil && ask.program.name == "curl" && ask.port == 443 && ask.expires_at - ask.at == ASK_SECONDS)
	wire_free(&ask)
	link_send(w.link, Give_Answer{9, true, false})
	over, _ := next(t, w, Ask_Is_Over)
	testing.expect_value(t, over.flow, 9)
	testing.expect(t, next_flow(t, w, 9))
	testing.expect_value(t, sync.atomic_load(&played.resumes), 1)
	// When the window goes, nobody waits for its answer.
	does(proc(h: ^Filter_Host) { opens_one(h, 10, 10) })
	ask, _ = next(t, w, Ask)
	wire_free(&ask)
	link_close(w.link)
	w.link = link_open(0, s.path, user_id())
	for _ in 0 ..< 1_000 do if sync.atomic_load(&played.resumes) < 2 do time.sleep(3 * time.Millisecond)
	testing.expect_value(t, sync.atomic_load(&played.resumes), 2)
}

@(test)
the_window_that_came_last_gets_what_happens_and_then_the_one_before_it_again :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	first := seat_make(&s)
	defer seat_free(first)
	next(t, first, Welcome)
	second := seat_make(&s)
	next(t, second, Welcome)
	time.sleep(50 * time.Millisecond)
	does(proc(h: ^Filter_Host) { opens_one(h, 1, 1) })
	testing.expect(t, next_flow(t, second, 1))
	seat_free(second)
	time.sleep(50 * time.Millisecond)
	does(proc(h: ^Filter_Host) { opens_one(h, 2, 1) })
	testing.expect(t, next_flow(t, first, 2))
	for r in first.replies do if b, is_batch := r.(Batch); is_batch do for event in b.events do testing.expect(t, event_flow(event) != 1)
}

@(test)
before_ice_is_removed_the_service_forgets_its_settings :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	w := seat_make(&s)
	defer seat_free(w)
	next(t, w, Welcome)
	link_send(w.link, Set_Firewall{{mode = .Lockdown}})
	link_send(w.link, Set_Authority{{1, 2}, {3, 4}})
	link_send(w.link, Forget_Everything{})
	next(t, w, Done_Forgetting)
	for name in ([]string{"firewall", "reading", "authority"}) do testing.expect(t, !os.exists(strings.concatenate({s.folder, "/", name}, context.temp_allocator)))

	// Somebody who stays after all gets everything kept again.
	link_send(w.link, Set_Firewall{{mode = .Ask}})
	for {
		status, ok := next(t, w, Service_Status)
		if !ok || status.mode == .Ask do break
	}
	server_stop(s.server)
	testing.expect(t, os.exists(strings.concatenate({s.folder, "/firewall"}, context.temp_allocator)))
	stage_start(t, &s)
}

// Ice is quit just as the service comes back: the window rests between two tries, is told to end, and the next try works.
@(test)
a_window_that_closes_while_the_service_comes_back_ends :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	server_stop(s.server)
	l := link_open(0, s.path, user_id())
	time.sleep(60 * time.Millisecond)
	stage_start(t, &s)
	closing := thread.create_and_start_with_poly_data(l, link_close, context) // what it frees is this test’s
	defer thread.destroy(closing)
	for _ in 0 ..< 1_000 do if !thread.is_done(closing) do time.sleep(3 * time.Millisecond)
	if !testing.expect(t, thread.is_done(closing), "it ends") do link_try_now(l)
	thread.join(closing)
}

@(test)
a_window_can_close_at_any_moment_of_connecting :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	for i in 0 ..< 60 {
		w := seat_make(&s)
		time.sleep(time.Duration(i) * 50 * time.Microsecond)
		seat_free(w)
	}
	// Also while it rests, because nobody was there.
	server_stop(s.server)
	for i in 0 ..< 10 {
		w := seat_make(&s)
		time.sleep(time.Duration(i) * time.Millisecond)
		seat_free(w)
	}
	w := seat_make(&s)
	defer seat_free(w)
	time.sleep(20 * time.Millisecond)
	stage_start(t, &s)
	_, ok := next(t, w, Welcome)
	testing.expect(t, ok, "and one that stays gets through")
}

@(private = "file")
Stranger :: struct { got: [dynamic]Reply, mutex: sync.Mutex, has_ended: sync.Sema }

@(private = "file")
stranger_calls :: proc(s: ^Stage, k: ^Stranger) -> ^Cable {
	socket, ok := cable_connect(s.path, user_id())
	assert(ok)
	return cable_open(socket, {k, proc(data: rawptr, cable: ^Cable, bytes: []u8) -> bool {
		k := cast(^Stranger)data
		reply, ok := wire_take(Reply, bytes)
		sync.guard(&k.mutex)
		if ok do append(&k.got, reply)
		return ok
	}, proc(data: rawptr, cable: ^Cable) { sync.sema_post(&(cast(^Stranger)data).has_ended) }})
}

@(private = "file")
stranger_free :: proc(k: ^Stranger) {
	for &r in k.got do wire_free(&r)
	delete(k.got)
}

@(test)
another_version_learns_which_one_this_is_and_nothing_else :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	k: Stranger
	defer stranger_free(&k)
	cable := stranger_calls(&s, &k)
	cable_send(cable, Request(Say_Hello{SERVICE_VERSION + 1}))
	cable_send(cable, Request(Set_Firewall{{mode = .Lockdown}}))
	time.sleep(100 * time.Millisecond)
	does(proc(h: ^Filter_Host) { opens_one(h, 1, 1) })
	time.sleep(200 * time.Millisecond)
	{
		sync.guard(&k.mutex)
		testing.expect(t, len(k.got) == 1 && k.got[0].(Welcome).version == SERVICE_VERSION)
	}
	testing.expect_value(t, s.server.firewall.mode, Firewall_Mode.Watch)
	cable_free(cable)
}

@(test)
noise_on_the_cable_ends_that_cable_and_nothing_else :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	w := seat_make(&s)
	defer seat_free(w)
	next(t, w, Welcome)
	context.random_generator = rand.default_random_generator()
	for round in 0 ..< 40 {
		socket, ok := cable_connect(s.path, user_id())
		// A Mac turns callers away while too many wait, and the window tries again then.
		for tries := 0; !ok && tries < 400; tries += 1 {
			time.sleep(5 * time.Millisecond)
			socket, ok = cable_connect(s.path, user_id())
		}
		if !testing.expect(t, ok) do break
		bytes: [600]u8
		for &b in bytes do b = u8(rand.uint32())
		// Half of them claim a length that fits, a few one that is far too long.
		if round % 2 == 0 do bytes[0], bytes[1], bytes[2], bytes[3] = u8(rand.int_max(256)), 0, 0, 0
		cable_socket_write(&socket, bytes[:])
		if round % 3 == 0 do cable_socket_end(&socket)
		cable_socket_free(&socket)
	}
	does(proc(h: ^Filter_Host) { opens_one(h, 1, 1) })
	testing.expect(t, next_flow(t, w, 1))
}

@(test)
the_window_does_not_talk_to_somebody_who_only_claims_to_be_the_service :: proc(t: ^testing.T) {
	// The tests don't run as the service would, so what answers here is somebody else.
	if user_id() == SERVICE_USER do return
	s := stage_make(t)
	defer stage_free(&s)
	_, ok := cable_connect(s.path)
	testing.expect(t, !ok)
	l := link_open(0, s.path)
	time.sleep(400 * time.Millisecond)
	testing.expect(t, !link_is_connected(l))
	taken := link_take(l)
	testing.expect_value(t, len(taken), 0)
	link_close(l)
}

@(test)
a_side_that_does_not_read_holds_nobody_up :: proc(t: ^testing.T) {
	s := stage_make(t)
	defer stage_free(&s)
	// It says hello, and then never reads.
	socket, ok := cable_connect(s.path, user_id())
	testing.expect(t, ok)
	hello := make([dynamic]u8, 4, context.temp_allocator)
	wire_put(&hello, Request(Say_Hello{SERVICE_VERSION}))
	hello[0] = u8(len(hello) - 4)
	cable_socket_write(&socket, hello[:])
	time.sleep(50 * time.Millisecond)
	started := time.tick_now()
	does(proc(h: ^Filter_Host) {
		for i in 0 ..< 200 {
			opens_one(h, u64(1000 + i), 1)
			bytes := make([]u8, 200_000)
			host_tell(h, Flow_Said{u64(1000 + i), {bytes = bytes}})
		}
	})
	done: sync.Sema
	@(static) finished: ^sync.Sema
	finished = &done
	defer finished = nil
	does(proc(h: ^Filter_Host) { sync.sema_post(finished) })
	testing.expect(t, sync.sema_wait_with_timeout(&done, 5 * time.Second))
	testing.expect(t, time.tick_since(started) < 2 * time.Second)
	cable_socket_end(&socket)
	cable_socket_free(&socket)
}
