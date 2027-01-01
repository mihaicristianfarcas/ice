package ice

import "core:slice"

// Brings what the service notices to the window, or keeps it on disk until a window is there.
//
// - Events travel in batches. A look at live traffic needs one every moment, a hidden window needs one a second.
// - The window confirms each batch. When it stops doing so, events go to disk instead of piling up in memory.
// - After a pause it gets what it missed first, in order, and only then what happens now.
// - Nothing runs while nothing happens. `delivery_turn` says when it wants to be called again, and only for events that wait.
//
// One thread owns it, the service's own (server.odin). It has no clock and no thread, so the tests can play both. `at`
// counts seconds on a clock that never jumps.

Delivery_Pace :: struct {
	watched:     f64, // while someone is looking
	unwatched:   f64, // while the window is hidden
	away:        f64, // while there is none. Longer means fewer writes, and this much can be lost if the service is killed
	full:        int, // so many events are enough for a batch of their own
	unconfirmed: int, // batches that may be on their way at once
	patience:    int, // so many events may wait for a window that is too slow. Then they go to disk
	heavy:       int, // nor is a batch larger than about this many bytes. What was read of a request can be half a megabyte
	burden:      int, // the same as `patience`, in bytes
}

DELIVERY_PACE :: Delivery_Pace{0.06, 1, 10, 512, 8, 8_192, 2 * 1024 * 1024, 24 * 1024 * 1024}
MOVES_MAX :: 20_000 // connections that moved some while no window was there. Far more than can be open at once

// Where events wait while no window takes them: the journal, or a list in a test.
Delivery_Store :: struct {
	data:    rawptr,
	adds:    proc(data: rawptr, events: []Event), // copies them
	next:    proc(data: rawptr, events_max: int) -> (batch: Batch, ok: bool), // the oldest, again until it is done. The caller owns it
	done:    proc(data: rawptr, number: u64),
	forgets: proc(data: rawptr),
}

Delivery_Outlet :: struct {
	data:      rawptr,
	sends:     proc(data: rawptr, batch: Batch), // writes it down at once, and keeps nothing of it
	completes: proc(data: rawptr, program: ^Program), // adds what takes too long to find out while a connection waits. May be nil
}

@(private = "file")
Delivery_Mode :: enum u8 { Away, Catching_Up, Live }

// One that was sent. Live events stay here until the window says that it has them, because they are nowhere else.
@(private = "file")
On_Its_Way :: struct { number: u64, events: []Event }

Delivery :: struct {
	pace:         Delivery_Pace,
	store:        Delivery_Store,
	outlet:       Delivery_Outlet,
	mode:         Delivery_Mode,
	waiting:      [dynamic]Event,
	weight:       int, // bytes of traffic in them
	due:          f64, // when they go, 0: nobody waits
	has_window:   bool,
	is_unwatched: bool,
	is_held_back: bool, // something waits for the window to confirm what it already has
	has_kept:     bool, // something went to disk after what is on its way
	on_its_way:   [dynamic]On_Its_Way,
	from_store:   u64, // the batch of the store that is on its way, in so many pieces
	pieces:       int,
	number:       u64, // of the last batch
	moved:        map[u64]Flow_Moved, // while no window was there. They would fill the disk one by one
	keeps_nothing: bool, // Ice is being removed, so nothing goes to disk any more
	late:         int, // events that came from disk
}

delivery_make :: proc(store: Delivery_Store, outlet: Delivery_Outlet, pace := DELIVERY_PACE) -> ^Delivery {
	return new_clone(Delivery{store = store, outlet = outlet, pace = pace})
}

// Writes down what is still in memory.
delivery_close :: proc(d: ^Delivery) {
	delivery_give_up(d)
	delivery_keep_moves(d)
	delete(d.waiting)
	delete(d.on_its_way)
	delete(d.moved)
	free(d)
}

// Takes over the event.
delivery_add :: proc(d: ^Delivery, event: Event, at: f64) {
	append(&d.waiting, event)
	before := d.weight
	d.weight += event_weight(event)
	is_full := len(d.waiting) % d.pace.full == 0 || d.weight / d.pace.heavy > before / d.pace.heavy
	if is_full {
		d.due = at
	} else if d.due == 0 && !d.is_held_back {
		d.due = at + (d.mode == .Away ? d.pace.away : d.is_unwatched && d.mode == .Live ? d.pace.unwatched : d.pace.watched)
	}
}

// Does what is due. The result is when to call it again, 0: only when something happens.
delivery_turn :: proc(d: ^Delivery, at: f64) -> f64 {
	if d.due == 0 || d.due > at do return d.due
	d.due = 0
	switch d.mode {
	case .Away:
		delivery_keep(d)
		// The window has been there all along, and has caught up with what it was sent.
		if d.has_window && len(d.on_its_way) == 0 do delivery_catch_up(d)
	case .Catching_Up:
		// They come after what is on disk. Too many of them go there as well.
		if delivery_is_too_much(d) do delivery_keep(d)
	case .Live: delivery_flush(d)
	}
	return d.due
}

// While nobody looks, events can wait longer and wake both sides less often.
delivery_watched :: proc(d: ^Delivery, is_watched: bool, at: f64) {
	d.is_unwatched = !is_watched
	if is_watched && len(d.waiting) > 0 && d.mode == .Live do d.due = at
}

// A window is there. What waited until now happened before anything new.
delivery_connect :: proc(d: ^Delivery) {
	delivery_give_up(d)
	d.has_window = true
	delivery_catch_up(d)
}

delivery_disconnect :: proc(d: ^Delivery) {
	delivery_give_up(d)
	d.has_window = false
}

delivery_got :: proc(d: ^Delivery, number: u64) {
	at := -1
	for b, i in d.on_its_way do if b.number == number { at = i; break }
	if at < 0 do return
	is_stored := d.on_its_way[at].events == nil
	events_discard(d.on_its_way[at].events)
	ordered_remove(&d.on_its_way, at)
	if is_stored {
		d.pieces -= 1
		if d.pieces > 0 do return
		d.store.done(d.store.data, d.from_store)
		if d.mode == .Catching_Up do delivery_catch_up(d)
		return
	}
	switch d.mode {
	case .Live: if d.is_held_back do delivery_flush(d)
	// It had stopped answering, and is back.
	case .Away: if len(d.on_its_way) == 0 do delivery_catch_up(d)
	case .Catching_Up:
	}
}

// Deletes what is on disk, and writes nothing more until `delivery_keep_again`.
delivery_forget :: proc(d: ^Delivery) {
	d.keeps_nothing = true
	clear(&d.moved)
	d.store.forgets(d.store.data)
}

delivery_keep_again :: proc(d: ^Delivery) { d.keeps_nothing = false }

@(private = "file")
delivery_is_too_much :: proc(d: ^Delivery) -> bool { return len(d.waiting) > d.pace.patience || d.weight > d.pace.burden }

@(private = "file")
delivery_take :: proc(d: ^Delivery) -> [dynamic]Event {
	events := d.waiting
	d.waiting, d.weight, d.due = {}, 0, 0
	if d.outlet.completes != nil do for event in events do #partial switch e in event {
	case ^Flow: if e.program != nil do d.outlet.completes(d.outlet.data, e.program)
	case Flow_Known: if e.program != nil do d.outlet.completes(d.outlet.data, e.program)
	}
	events_fold(&events)
	return events
}

@(private = "file")
delivery_flush :: proc(d: ^Delivery) {
	d.due = 0
	if len(d.on_its_way) >= d.pace.unconfirmed {
		// The next confirmation brings us back here. Until then nothing is due.
		d.is_held_back = true
		if delivery_is_too_much(d) {
			d.mode, d.is_held_back, d.has_kept = .Away, false, true
			delivery_keep(d)
		}
		return
	}
	d.is_held_back = false
	events := delivery_take(d)
	defer delete(events)
	for rest := events[:]; len(rest) > 0; {
		piece := delivery_piece(d, &rest)
		d.number += 1
		// Written down in order, whatever becomes of the one before.
		append(&d.on_its_way, On_Its_Way{d.number, slice.clone(piece)})
		d.outlet.sends(d.outlet.data, {d.number, piece})
	}
}

// The first of them that are light enough to travel together, and one at least.
@(private = "file")
delivery_piece :: proc(d: ^Delivery, rest: ^[]Event) -> []Event {
	weight, n := 0, 0
	for n < len(rest) {
		weight += event_weight(rest[n])
		if n > 0 && weight > d.pace.heavy do break
		n += 1
	}
	defer rest^ = rest[n:]
	return rest[:n]
}

// Hands over one batch after the other from disk, and goes live when there are none left.
@(private = "file")
delivery_catch_up :: proc(d: ^Delivery) {
	d.mode = .Catching_Up
	for {
		batch, ok := d.store.next(d.store.data, d.pace.full)
		if ok {
			d.from_store, d.pieces = batch.number, 0
			d.late += len(batch.events)
			for rest := batch.events; len(rest) > 0; {
				piece := delivery_piece(d, &rest)
				d.number += 1
				d.pieces += 1
				append(&d.on_its_way, On_Its_Way{d.number, nil})
				d.outlet.sends(d.outlet.data, {d.number, piece})
			}
			is_empty := d.pieces == 0
			wire_free(&batch)
			if !is_empty do return
			d.store.done(d.store.data, d.from_store)
			continue
		}
		if !delivery_is_too_much(d) || d.keeps_nothing do break
		delivery_keep(d)
	}
	d.mode, d.has_kept = .Live, false
	moves := make([dynamic]Event, 0, len(d.moved), context.temp_allocator)
	for _, m in d.moved do append(&moves, m)
	clear(&d.moved)
	inject_at(&d.waiting, 0, ..moves[:])
	if len(d.waiting) > 0 do delivery_flush(d)
}

// The window is gone. What it didn't confirm goes to disk, in front of what came later.
@(private = "file")
delivery_give_up :: proc(d: ^Delivery) {
	first := make([dynamic]Event, context.temp_allocator)
	for b in d.on_its_way {
		append(&first, ..b.events)
		delete(b.events)
	}
	clear(&d.on_its_way)
	if len(first) > 0 && !d.keeps_nothing {
		later: [dynamic]Batch
		defer delete(later)
		// Only a window that had stopped answering leaves something on disk that is newer than what it was sent.
		if d.has_kept do for {
			batch := d.store.next(d.store.data, d.pace.full) or_break
			d.store.done(d.store.data, batch.number)
			append(&later, batch)
		}
		d.store.adds(d.store.data, first[:])
		for &batch in later {
			d.store.adds(d.store.data, batch.events)
			wire_free(&batch)
		}
	}
	for event in first do event_free(event)
	d.mode, d.is_held_back, d.has_kept, d.pieces = .Away, false, false, 0
	delivery_keep(d)
}

@(private = "file")
delivery_keep :: proc(d: ^Delivery) {
	events := delivery_take(d)
	defer delete(events)
	lasting := make([dynamic]Event, 0, len(events), context.temp_allocator)
	for event in events {
		if e, is_move := event.(Flow_Moved); is_move {
			known := d.moved[e.id]
			d.moved[e.id] = {e.id, max(known.at, e.at), known.out + e.out, known.inn + e.inn}
			continue
		}
		#partial switch e in event {
		case Flow_Closed, Flow_Blocked:
			// Nothing may move after the end, so what moved before goes in front of it.
			if m, has_moved := d.moved[event_flow(event)]; has_moved {
				append(&lasting, m)
				delete_key(&d.moved, m.id)
			}
		}
		append(&lasting, event)
	}
	if !d.keeps_nothing && len(lasting) > 0 do d.store.adds(d.store.data, lasting[:])
	for event in lasting do event_free(event)
	if len(d.moved) > MOVES_MAX do delivery_keep_moves(d)
}

@(private = "file")
delivery_keep_moves :: proc(d: ^Delivery) {
	moves := make([dynamic]Event, 0, len(d.moved), context.temp_allocator)
	for _, m in d.moved do append(&moves, m)
	if !d.keeps_nothing && len(moves) > 0 do d.store.adds(d.store.data, moves[:])
	clear(&d.moved)
}

@(private = "file")
events_discard :: proc(events: []Event) {
	for event in events do event_free(event)
	delete(events)
}
