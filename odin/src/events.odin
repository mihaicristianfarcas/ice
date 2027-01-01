package ice

import "core:strings"

// What events do to a connection, and how several of them become one message.

EXCHANGES_MAX :: 2_000 // of one connection. What came later is only counted
CHUNKS_MAX :: 2_000

// 0 for what isn't about one connection.
event_flow :: proc(event: Event) -> u64 {
	#partial switch e in event {
	case ^Flow: return e.id
	case Flow_Moved: return e.id
	case Flow_Closed: return e.id
	case Flow_Named: return e.id
	case Flow_Greeted: return e.id
	case Flow_Asked: return e.id
	case Flow_Read: return e.id
	case Flow_Said: return e.id
	case Flow_Blocked: return e.id
	case Flow_Placed: return e.id
	case Flow_Known: return e.id
	}
	return 0
}

// Takes over the event, and frees what the connection doesn't keep of it. False when it changed nothing. Whose program it
// is stays with whoever owns the connection (`Flow_Known`).
flow_apply :: proc(f: ^Flow, event: Event) -> bool {
	#partial switch e in event {
	case Flow_Moved:
		f.out += e.out
		f.inn += e.inn
		f.last_moved = max(f.last_moved, e.at)
		activity_add(&f.activity, e.at - f.started, e.out, e.inn)
	case Flow_Closed:
		if f.state != .Active do return false
		f.state, f.ended = .Closed, max(e.at, f.started)
		shrink(&f.activity.samples)
	case Flow_Named:
		if e.is_corrected && e.host != "" {
			delete(f.host)
			texts_free(f.cnames)
			f.host, f.cnames = "", nil
		}
		if e.host != "" && f.host == "" do f.host = e.host
		else do delete(e.host)
		if len(e.cnames) > 0 && len(f.cnames) == 0 do f.cnames = e.cnames
		else do texts_free(e.cnames)
		if e.lookup.asked_at > 0 do f.lookup = e.lookup
		if e.greeted_at > 0 do f.greeting, f.secured_at = true, max(e.greeted_at, f.started)
	case Flow_Greeted:
		if e.hello == nil do return false
		// The name that was asked for says more than the one in the greeting, which can be made up.
		if f.host == "" && e.hello.name != "" do f.host = strings.clone(e.hello.name)
		hello_free(f.hello)
		f.hello, f.greeting = e.hello, true
		if f.secured_at == 0 do f.secured_at = max(e.at, f.started)
	case Flow_Asked:
		question_free(f.question)
		f.question = e.question
	case Flow_Read:
		fresh := e.exchange
		f.is_read = true
		for &x in f.exchanges do if x.id == fresh.id {
			wire_free(&x)
			x = fresh
			return true
		}
		if len(f.exchanges) < EXCHANGES_MAX do append(&f.exchanges, fresh)
		else do wire_free(&fresh)
	case Flow_Said:
		chunk := e.chunk
		if len(f.chunks) >= CHUNKS_MAX { wire_free(&chunk); return false }
		append(&f.chunks, chunk)
	case Flow_Blocked:
		delete(f.blocked_by)
		f.state, f.ended, f.blocked_by, f.is_switched = .Blocked, max(e.at, f.started), e.by, e.is_switched
	case Flow_Placed:
		if e.local_port != 0 do f.local, f.local_port = e.local, e.local_port
		delete(f.network)
		f.network, f.is_vpn = e.network, e.is_vpn
	case:
		event_free(event)
		return false
	}
	return true
}

// Folds together what belongs together, so that a connection which opened and closed within one batch is one event. Only
// bytes are added up. Everything else is kept, in the order it happened.
events_fold :: proc(events: ^[dynamic]Event) {
	if len(events) < 2 do return
	starts := make(map[u64]int, context.temp_allocator)
	moves := make(map[u64]int, context.temp_allocator)
	n := 0
	for event in events {
		id := event_flow(event)
		if at, has_start := starts[id]; has_start && id != 0 {
			start := events[at].(^Flow)
			#partial switch e in event {
			case ^Flow, Flow_Read, Flow_Said: // what was said can be large, and a second start isn't about the first one
			case Flow_Known:
				if e.program != nil { program_free(start.program); start.program = e.program }
				continue
			case:
				flow_apply(start, event)
				continue
			}
		}
		#partial switch e in event {
		case ^Flow: if id not_in starts do starts[id] = n
		case Flow_Moved:
			if at, has_moved := moves[id]; has_moved {
				earlier := &events[at].(Flow_Moved)
				earlier.at, earlier.out, earlier.inn = max(earlier.at, e.at), earlier.out + e.out, earlier.inn + e.inn
				continue
			}
			moves[id] = n
		case Flow_Closed, Flow_Blocked:
			// Bytes that move after this must not be counted before it.
			delete_key(&moves, id)
		}
		events[n] = event
		n += 1
	}
	resize(events, n)
}

// How many bytes of traffic an event carries. Everything else in it is small.
event_weight :: proc(event: Event) -> int {
	#partial switch e in event {
	case Flow_Said: return len(e.chunk.bytes)
	case Flow_Read: return len(e.exchange.request_body) + len(e.exchange.answer_body)
	}
	return 0
}
