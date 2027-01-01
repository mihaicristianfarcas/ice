package ice

import "core:slice"
import "core:strings"
import "core:testing"

// How events reach the window. The clock and both ends are played here, so nothing has to be waited for.

@(private = "file")
Desk :: struct {
	delivery: ^Delivery,
	disk:     [dynamic][]u8, // events as bytes, the oldest first
	first:    u64, // how many are done
	outbox:   [dynamic]Batch, // what the window was sent, as copies
	confirms: bool,
	at:       f64,
}

@(private = "file")
desk_make :: proc(pace := DELIVERY_PACE) -> ^Desk {
	k := new(Desk)
	k.confirms = true
	k.delivery = delivery_make(desk_store(k), desk_outlet(k), pace)
	return k
}

@(private = "file")
desk_store :: proc(k: ^Desk) -> Delivery_Store {
	return {
		data = k,
		adds = proc(data: rawptr, events: []Event) {
			k := cast(^Desk)data
			for event in events {
				bytes: [dynamic]u8
				wire_put(&bytes, event)
				shrink(&bytes)
				append(&k.disk, bytes[:])
			}
		},
		next = proc(data: rawptr, events_max: int) -> (batch: Batch, ok: bool) {
			k := cast(^Desk)data
			n := min(len(k.disk), events_max)
			if n == 0 do return
			batch = {k.first + u64(n), make([]Event, n)}
			for bytes, i in k.disk[:n] do batch.events[i], _ = wire_take(Event, bytes)
			return batch, true
		},
		done = proc(data: rawptr, number: u64) {
			k := cast(^Desk)data
			n := int(number - k.first)
			if n <= 0 || n > len(k.disk) do return
			for bytes in k.disk[:n] do delete(bytes)
			remove_range(&k.disk, 0, n)
			k.first = number
		},
		forgets = proc(data: rawptr) {
			k := cast(^Desk)data
			for bytes in k.disk do delete(bytes)
			k.first += u64(len(k.disk))
			clear(&k.disk)
		},
	}
}

@(private = "file")
desk_outlet :: proc(k: ^Desk) -> Delivery_Outlet {
	return {data = k, sends = proc(data: rawptr, batch: Batch) {
		k := cast(^Desk)data
		bytes := make([dynamic]u8, context.temp_allocator)
		wire_put(&bytes, batch)
		copied, ok := wire_take(Batch, bytes[:])
		assert(ok)
		append(&k.outbox, copied)
	}}
}

@(private = "file")
desk_free :: proc(k: ^Desk) {
	delivery_close(k.delivery)
	for bytes in k.disk do delete(bytes)
	for &b in k.outbox do wire_free(&b)
	delete(k.disk)
	delete(k.outbox)
	free(k)
}

// Lets time pass, and plays a window that confirms what it gets.
@(private = "file")
passes :: proc(k: ^Desk, seconds: f64) {
	end := k.at + seconds
	confirmed := 0
	for {
		due := delivery_turn(k.delivery, k.at)
		for k.confirms && confirmed < len(k.outbox) {
			delivery_got(k.delivery, k.outbox[confirmed].number)
			confirmed += 1
			due = delivery_turn(k.delivery, k.at)
		}
		if due == 0 || due > end do break
		k.at = max(k.at, due)
	}
	k.at = end
}

@(private = "file")
starts :: proc(k: ^Desk, id: u64) {
	f := new(Flow)
	f.id, f.started, f.program = id, 1000 + k.at, new_clone(Program{name = strings.clone("curl"), path = strings.clone("/usr/bin/curl")})
	delivery_add(k.delivery, f, k.at)
}

@(private = "file")
moves :: proc(k: ^Desk, id: u64, out, inn: u64) { delivery_add(k.delivery, Flow_Moved{id, 1000 + k.at, out, inn}, k.at) }

@(private = "file")
says :: proc(k: ^Desk, id: u64, first: u8, size: int) {
	bytes := make([]u8, size)
	bytes[0] = first
	delivery_add(k.delivery, Flow_Said{id, {at = 1000 + k.at, bytes = bytes}}, k.at)
}

// In the order in which the window got them, each once, however often it was sent.
@(private = "file")
started :: proc(k: ^Desk) -> []u64 {
	ids := make([dynamic]u64, context.temp_allocator)
	for b in k.outbox do for event in b.events do if f, ok := event.(^Flow); ok && !slice.contains(ids[:], f.id) do append(&ids, f.id)
	return ids[:]
}

// What a window that reads all of it would have counted for this connection.
@(private = "file")
counted :: proc(k: ^Desk, id: u64) -> (out, inn: u64, is_closed: bool) {
	for b in k.outbox do for event in b.events do if event_flow(event) == id do #partial switch e in event {
	case ^Flow: out, inn, is_closed = out + e.out, inn + e.inn, is_closed || e.state == .Closed
	case Flow_Moved: out, inn = out + e.out, inn + e.inn
	case Flow_Closed: is_closed = true
	}
	return
}

@(private = "file")
is_in_order :: proc(ids: []u64, first: u64, count: int) -> bool {
	if len(ids) != count do return false
	for id, i in ids do if id != first + u64(i) do return false
	return true
}

@(test)
folding_keeps_every_byte_and_every_fact_and_a_short_connection_becomes_one_event :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	flow := new_clone(Flow{id = 1, started = 10, program = new(Program)})
	events := make([dynamic]Event)
	append(&events, Event(Flow_Moved{2, 11, 1, 2}), flow, Flow_Moved{1, 12, 10, 0}, Flow_Greeted{1, 12, new_clone(Hello{name = strings.clone("a.example")})}, Flow_Moved{2, 13, 3, 4})
	append(&events, Event(Flow_Named{id = 2, host = strings.clone("b.example")}), Flow_Moved{2, 14, 5, 6}, Flow_Moved{1, 14, 1, 99}, Flow_Closed{1, 15}, Flow_Closed{2, 15}, Flow_Moved{2, 16, 7, 0})
	events_fold(&events)
	testing.expect_value(t, len(events), 5)
	moved, whole := events[0].(Flow_Moved), events[1].(^Flow)
	testing.expect(t, moved.out == 9 && moved.inn == 12 && moved.at == 14)
	testing.expect(t, whole.state == .Closed && whole.out == 11 && whole.inn == 99 && whole.host == "a.example" && whole.hello != nil && whole.ended == 15)
	testing.expect(t, events[2].(Flow_Named).host == "b.example" && events[3].(Flow_Closed).id == 2 && events[4].(Flow_Moved).out == 7)
}

@(test)
while_no_window_is_there_everything_is_kept_and_comes_first_in_order_once_one_is :: proc(t: ^testing.T) {
	k := desk_make()
	defer desk_free(k)
	for id in 1 ..= u64(1_500) do starts(k, id)
	moves(k, 1, 70, 5)
	moves(k, 1, 30, 5)
	testing.expect(t, len(k.disk) == 0)
	passes(k, 11)
	testing.expect(t, len(k.disk) > 0 && len(k.outbox) == 0)
	moves(k, 2, 0, 9)
	passes(k, 11)
	on_disk := len(k.disk)
	moves(k, 2, 0, 9)
	passes(k, 11)
	testing.expect(t, len(k.disk) == on_disk, "bytes alone don’t fill the disk")
	delivery_connect(k.delivery)
	starts(k, 1_501)
	passes(k, 1)
	testing.expect(t, is_in_order(started(k), 1, 1_501))
	out, inn, _ := counted(k, 1)
	testing.expect(t, out == 100 && inn == 10)
	_, inn, _ = counted(k, 2)
	testing.expect(t, inn == 18 && len(k.disk) == 0 && k.delivery.late >= 1_500)
}

@(test)
what_moved_while_no_window_was_there_comes_before_the_end_of_the_connection :: proc(t: ^testing.T) {
	k := desk_make()
	defer desk_free(k)
	starts(k, 1)
	passes(k, 11)
	moves(k, 1, 5, 6)
	passes(k, 11)
	delivery_add(k.delivery, Flow_Closed{1, 1030}, k.at)
	passes(k, 11)
	delivery_connect(k.delivery)
	passes(k, 1)
	n := 0
	for b in k.outbox do for event in b.events {
		#partial switch e in event {
		case Flow_Moved: testing.expect(t, n == 1 && e.out == 5)
		case Flow_Closed: testing.expect(t, n == 2)
		}
		n += 1
	}
	testing.expect_value(t, n, 3)
}

@(test)
what_the_window_did_not_confirm_is_sent_again_also_after_the_service_was_restarted :: proc(t: ^testing.T) {
	k := desk_make()
	defer desk_free(k)
	for id in 1 ..= u64(600) do starts(k, id)
	passes(k, 11)
	k.confirms = false
	delivery_connect(k.delivery)
	passes(k, 1)
	testing.expect_value(t, len(k.outbox), 1)
	// The window closes in the middle of it.
	delivery_disconnect(k.delivery)
	starts(k, 601)
	delivery_close(k.delivery)
	k.delivery = delivery_make(desk_store(k), desk_outlet(k))
	k.confirms = true
	delivery_connect(k.delivery)
	starts(k, 602)
	passes(k, 1)
	testing.expect(t, is_in_order(started(k), 1, 602))
	// Live events that it never confirmed are on nobody's disk yet.
	k.confirms = false
	starts(k, 603)
	passes(k, 1)
	moves(k, 603, 1, 0)
	delivery_disconnect(k.delivery)
	testing.expect_value(t, len(k.disk), 1)
	k.confirms = true
	delivery_connect(k.delivery)
	passes(k, 1)
	testing.expect(t, is_in_order(started(k), 1, 603))
}

@(test)
a_window_that_stops_answering_costs_disk_and_not_memory_and_misses_nothing :: proc(t: ^testing.T) {
	pace := DELIVERY_PACE
	pace.full, pace.patience, pace.unconfirmed = 50, 500, 2
	for leaves in ([]bool{false, true}) {
		k := desk_make(pace)
		defer desk_free(k)
		delivery_connect(k.delivery)
		k.confirms = false
		for id in 1 ..= u64(5_000) {
			starts(k, id)
			passes(k, 0.01)
		}
		testing.expect(t, len(k.disk) > 3_000 && len(k.delivery.waiting) <= 1_100)
		testing.expect(t, len(k.outbox) <= pace.unconfirmed)
		if leaves {
			// It never comes back, and the next one gets all of it, still in order.
			delivery_disconnect(k.delivery)
			testing.expect_value(t, len(k.disk), 5_000)
			for &b in k.outbox do wire_free(&b)
			clear(&k.outbox)
			delivery_connect(k.delivery)
		}
		k.confirms = true
		passes(k, 20)
		testing.expect(t, is_in_order(started(k), 1, 5_000))
		starts(k, 5_001)
		passes(k, 1)
		testing.expect(t, is_in_order(started(k), 1, 5_001))
	}
}

@(test)
what_was_read_of_large_requests_goes_in_several_messages_and_to_disk_when_nobody_takes_it :: proc(t: ^testing.T) {
	pace := DELIVERY_PACE
	pace.heavy, pace.burden, pace.unconfirmed = 10_000, 60_000, 2
	k := desk_make(pace)
	defer desk_free(k)
	k.confirms = false
	delivery_connect(k.delivery)
	for i in 0 ..< 100 {
		says(k, u64(i + 1), u8(i), 4_000)
		if i % 5 == 0 do passes(k, 0.1)
	}
	testing.expect(t, len(k.disk) > 0)
	k.confirms = true
	passes(k, 20)
	n := 0
	for b in k.outbox {
		weight := 0
		for event in b.events {
			weight += event_weight(event)
			testing.expect_value(t, event.(Flow_Said).chunk.bytes[0], u8(n))
			n += 1
		}
		testing.expect(t, weight <= pace.heavy)
	}
	testing.expect(t, n == 100 && k.delivery.late > 0)
}

@(test)
it_sends_less_often_while_nobody_looks_and_at_once_when_someone_does :: proc(t: ^testing.T) {
	pace := DELIVERY_PACE
	pace.unwatched = 30
	k := desk_make(pace)
	defer desk_free(k)
	delivery_connect(k.delivery)
	starts(k, 1)
	passes(k, 0.05)
	testing.expect_value(t, len(k.outbox), 0)
	passes(k, 0.02)
	testing.expect_value(t, len(k.outbox), 1)
	testing.expect(t, delivery_turn(k.delivery, k.at) == 0, "nothing runs while nothing happens")
	delivery_watched(k.delivery, false, k.at)
	for id in 2 ..= u64(21) do starts(k, id)
	passes(k, 10)
	testing.expect_value(t, len(k.outbox), 1)
	delivery_watched(k.delivery, true, k.at)
	passes(k, 0)
	testing.expect(t, len(k.outbox) == 2 && is_in_order(started(k), 1, 21))
}

@(test)
before_ice_is_removed_nothing_stays_on_disk_and_nothing_new_gets_there_until_it_stays_after_all :: proc(t: ^testing.T) {
	k := desk_make()
	defer desk_free(k)
	starts(k, 1)
	passes(k, 11)
	testing.expect(t, len(k.disk) == 1)
	delivery_forget(k.delivery)
	starts(k, 2)
	moves(k, 9, 1, 1)
	passes(k, 11)
	testing.expect(t, len(k.disk) == 0)
	// A window that is still there gets what happens all the same.
	delivery_connect(k.delivery)
	starts(k, 3)
	passes(k, 1)
	testing.expect(t, is_in_order(started(k), 3, 1))
	delivery_disconnect(k.delivery)
	delivery_keep_again(k.delivery)
	starts(k, 4)
	passes(k, 11)
	testing.expect(t, len(k.disk) == 1)
}

@(test)
a_program_is_completed_before_it_is_sent :: proc(t: ^testing.T) {
	k := desk_make()
	defer desk_free(k)
	k.delivery.outlet.completes = proc(data: rawptr, program: ^Program) { delete(program.sha256); program.sha256 = strings.clone("abc") }
	delivery_connect(k.delivery)
	starts(k, 1)
	passes(k, 1)
	testing.expect_value(t, k.outbox[0].events[0].(^Flow).program.sha256, "abc")
}
