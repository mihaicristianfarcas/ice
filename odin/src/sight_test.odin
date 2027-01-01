package ice

import "core:testing"

@(private = "file")
Eyes :: struct { e: ^Explorer, s: ^Store }

@(private = "file")
eyes_make :: proc(presence: Service_Presence) -> (y: Eyes) {
	y.s = store_make()
	y.e = explorer_make(y.s)
	y.e.control = control_make("", false)
	y.e.control.presence = presence
	return
}

@(private = "file")
eyes_free :: proc(y: ^Eyes) {
	explorer_free(y.e)
	control_free(y.e.control)
	store_free(y.s)
}

@(private = "file")
seen :: proc(y: ^Eyes, id: u64, started: Moment, is_served: bool) -> ^Flow {
	f := new(Flow)
	f.id, f.started, f.last_moved, f.is_served = id, started, started + 5, is_served
	f.remote, f.remote_port = address_v4(203, 0, 113, 10), 443
	f.program = new(Program)
	store_apply(y.s, f)
	return f
}

@(test)
what_the_service_sees_is_not_told_twice :: proc(t: ^testing.T) {
	y := eyes_make(.Running)
	defer eyes_free(&y)
	c := y.e.control
	sight_begin(y.e)
	testing.expect(t, !c.sight.is_alone && sight_due(c, clock_seconds()) > 0, "it waits for the service")
	mine, earlier, now := seen(&y, 1, 500, false), seen(&y, 2, 90, true), seen(&y, 3, 200, true)
	sight_served(y.e, 100)
	c.has_welcome = true
	testing.expect(t, mine.state == .Closed && mine.ended == 505)
	testing.expect(t, earlier.state == .Closed, "from before the service began")
	testing.expect(t, now.state == .Active, "the service tells how it ends")
	testing.expect(t, sight_due(c, clock_seconds() + 60) < 0 && !c.sight.is_alone)
}

@(test)
without_the_service_the_monitor_takes_over :: proc(t: ^testing.T) {
	y := eyes_make(.Running)
	defer eyes_free(&y)
	c := y.e.control
	sight_begin(y.e)
	sight_served(y.e, 100)
	c.has_welcome = true
	f := seen(&y, 1, 200, true)
	append(&c.asks, wire_copy(Ask{flow = 1, host = "example.com"}))
	c.has_welcome = false
	sight_lost(y.e)
	testing.expect(t, len(c.asks) == 0, "nobody waits for an answer")
	sight_tick(y.e, clock_seconds())
	testing.expect(t, f.state == .Active && !c.sight.is_alone, "an update takes a moment")
	sight_tick(y.e, clock_seconds() + SERVICE_PATIENCE + 1)
	testing.expect(t, f.state == .Closed && f.ended == 205 && c.sight.is_alone)
	// A computer without a service has nobody to wait for.
	other := eyes_make(.Missing)
	defer eyes_free(&other)
	sight_begin(other.e)
	testing.expect(t, other.e.control.sight.is_alone && sight_due(other.e.control, clock_seconds()) < 0)
}

@(test)
beginning_anew_tells_of_everything_once_more_and_of_nothing_twice :: proc(t: ^testing.T) {
	m: Monitor
	m.events = make([dynamic]Event)
	defer { for e in m.events do event_free(e); delete(m.events) }
	flow :: proc(id: u64) -> Event { f := new(Flow); f.id = id; return f }
	monitor_give(&m, {flow(1), Flow_Moved{1, 0, 1, 1}, Icon_Found{}})
	monitor_again(&m)
	testing.expect_value(t, len(m.events), 1) // the icon
	monitor_give(&m, {flow(2)}) // from a look that had already begun
	testing.expect_value(t, len(m.events), 1)
	m.is_anew = false
	monitor_give(&m, {flow(3)})
	testing.expect_value(t, len(m.events), 2)
}
