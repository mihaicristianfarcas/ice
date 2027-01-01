package ice

import "core:math"

// Who sees the connections. Ice's own monitor looks at the system's list, and the service sees each connection as it opens.
// Both would tell of the same ones, so only one of them counts at any moment.
//
// A window that opens while the service runs first waits for it. When the service goes away, an update may be putting in a
// fresh one, so that gets the same time. Then the monitor takes over.

SERVICE_PATIENCE :: 3.0 // seconds

Sight :: struct {
	is_alone:   bool, // the monitor is the one that counts
	alone_from: f64, // on the frame's clock, while Ice waits for the service
}

sight_begin :: proc(e: ^Explorer) {
	c := e.control
	c.sight = {alone_from = clock_seconds() + SERVICE_PATIENCE}
	if c.presence != .Running && c.presence != .Old do sight_alone(e)
}

// The service says hello.
sight_served :: proc(e: ^Explorer, since: Moment) {
	e.control.sight = {}
	// What the monitor saw, the service has seen itself or tells of now. What an earlier service saw is over: this one told
	// of everything that was open when it began.
	for f in e.store.flows do if f.state == .Active && !f.is_carried && (!f.is_served || f.started < since) do sight_ends(e.store, f)
}

sight_lost :: proc(e: ^Explorer) {
	// Nothing waits for an answer any more: without the service everything goes through.
	for &a in e.control.asks do wire_free(&a)
	clear(&e.control.asks)
	if !e.control.sight.is_alone do e.control.sight.alone_from = clock_seconds() + SERVICE_PATIENCE
}

// Seconds until the monitor takes over, below 0 when that isn't due.
sight_due :: proc(c: ^Control, now: f64) -> f64 {
	if c.is_demo || c.sight.is_alone || c.has_welcome do return -1
	return max(0, c.sight.alone_from - now)
}

sight_tick :: proc(e: ^Explorer, now: f64) { if sight_due(e.control, now) == 0 do sight_alone(e) }

@(private = "file")
sight_alone :: proc(e: ^Explorer) {
	e.control.sight = {is_alone = true}
	// Whether they are still open is something only the service knew. The monitor tells of those that are.
	for f in e.store.flows do if f.state == .Active && f.is_served do sight_ends(e.store, f)
	if app.monitor != nil do monitor_again(app.monitor)
}

// The last moment that Ice knows about is the last time it moved something.
@(private = "file")
sight_ends :: proc(s: ^Store, f: ^Flow) { store_apply(s, Flow_Closed{f.id, math.max(f.last_moved, f.started)}) }
