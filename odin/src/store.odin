package ice

import "base:runtime"
import "core:slice"
import "core:strings"
import "core:time"

// What Ice remembers. Only the main thread touches it: whoever looks at the network hands over events, and a frame takes
// them in. So nothing here needs a lock.

FLOWS_MAX :: 25_000
FLOWS_AGE_MAX :: 7 * 86_400
MUTED_MAX :: 1_000

Flow_Moved :: struct { id: u64, at: Moment, out, inn: u64 }
Flow_Closed :: struct { id: u64, at: Moment }
Flow_Named :: struct { id: u64, host: string, cnames: []string, lookup: Lookup, greeted_at: Moment, is_corrected: bool } // the store takes the names over. A corrected one takes the place of the name before

// For the programs from the record, which were read before anybody could look for their icons.
Icon_Found :: struct { path: string, icon: ^Icon `wire:"-"` }

Flow_Greeted :: struct { id: u64, at: Moment, hello: ^Hello }
Flow_Asked :: struct { id: u64, question: ^Name_Question } // a lookup, or its answer
Flow_Read :: struct { id: u64, exchange: Exchange } // again with the same exchange when its answer came
Flow_Said :: struct { id: u64, chunk: Chunk }
Flow_Blocked :: struct { id: u64, at: Moment, by: string, is_switched: bool }
Flow_Placed :: struct { id: u64, local: Address, local_port: u16, network: string, is_vpn: bool } // which way it went
Flow_Known :: struct { id: u64, program: ^Program } // what the file of its program said, a moment later
Flow_Unread :: struct { id: u64, why: string } // Ice was asked to read it and doesn't, in words for the reader

// The store takes over what is in it. New ones go at the end: the journal keeps their numbers.
Event :: union {
	^Flow, Flow_Moved, Flow_Closed, Flow_Named, Icon_Found, Sees,
	Flow_Greeted, Flow_Asked, Flow_Read, Flow_Said, Flow_Blocked, Flow_Placed, Flow_Known,
	Flow_Unread,
}

Store :: struct {
	allocator:  runtime.Allocator,
	flows:      [dynamic]^Flow, // in the order they came
	by_id:      map[u64]^Flow,
	kept_since: Moment, // from when on every connection is still here. 0: none had to make room yet
	programs:   map[string]^Program,
	examiner:   ^Examiner,
	policy:     ^Firewall_Policy, // borrowed, nil for FIREWALL_DEFAULT. Call `store_judge_all` when it changed
	muted:      map[string]bool, // "flag|app": the reader said it's fine
	sees:       Sees,
	is_paused:  bool,
	version:    int, // goes up when anything changed
	judges_again: bool, // the rules changed, so everything is looked at anew
	noticed:    [dynamic]u64, // what has something new to look at, until somebody asked. Limited
	started:    [dynamic]u64, // began since the events were last taken. Limited
	unsaved:    [dynamic]^Flow, // changed, and not yet in the record. Only the ones still in `flows`
	said_unsaved: int, // bytes of what was said on them
	moved_out, moved_in: u64, // by all of them, since Ice began to look
}

now_moment :: proc() -> Moment { return f64(time.to_unix_nanoseconds(time.now())) / 1e9 }

store_make :: proc(allocator := context.allocator) -> ^Store {
	s := new(Store, allocator)
	s.allocator = allocator
	s.sees = {true, true, true} // until the monitor knows better
	s.flows.allocator, s.unsaved.allocator, s.noticed.allocator, s.started.allocator = allocator, allocator, allocator, allocator
	s.by_id.allocator, s.programs.allocator, s.muted.allocator = allocator, allocator, allocator
	context.allocator = allocator
	s.examiner = examiner_make()
	return s
}

store_free :: proc(s: ^Store) {
	context.allocator = s.allocator
	for f in s.flows do flow_free(s, f)
	delete(s.flows)
	delete(s.by_id)
	delete(s.programs)
	examiner_free(s.examiner)
	for key in s.muted do delete(key)
	delete(s.muted)
	delete(s.unsaved)
	delete(s.noticed)
	delete(s.started)
	free(s)
}

program_key :: proc(p: ^Program) -> string {
	pid: [4]u8 = transmute([4]u8)p.pid
	return strings.concatenate({p.path, "\x00", p.name, "\x00", string(pid[:]), p.command}, context.temp_allocator)
}

program_free :: proc(p: ^Program) {
	wire_free(p)
	free(p)
}

// For a connection that never got into the store.
flow_discard :: proc(f: ^Flow) {
	if f.program != nil && f.program.uses == 0 do program_free(f.program)
	f.program = nil
	wire_free(f)
	free(f)
}

@(private = "file")
flow_free :: proc(s: ^Store, f: ^Flow) {
	f.program.uses -= 1
	if f.program.uses == 0 {
		key, _ := delete_key(&s.programs, program_key(f.program))
		delete(key)
	}
	flow_discard(f)
}

store_flow :: proc(s: ^Store, id: u64) -> ^Flow { return s.by_id[id] }

store_apply :: proc(s: ^Store, event: Event) {
	context.allocator = s.allocator
	switch e in event {
	case ^Flow:
		// While Ice is paused nothing new is kept.
		if s.is_paused || e.id in s.by_id { flow_discard(e); return }
		store_add(s, e)
		if len(s.started) < STARTED_MAX do append(&s.started, e.id)
		examiner_meet(s.examiner, e)
		store_judge(s, e, e.started)
		store_note(s, e, {.Row, .Words})
	case Flow_Moved, Flow_Closed, Flow_Named, Flow_Greeted, Flow_Asked, Flow_Read, Flow_Said, Flow_Blocked, Flow_Placed:
		f := s.by_id[event_flow(event)]
		event := event
		_, is_moved := event.(Flow_Moved)
		if f == nil || is_moved && s.is_paused { event_free(event); return }
		had_name, was_silent := f.host != "", flow_bytes(f) == 0
		at, what, is_worth_a_look := f.last_moved, Unsaved{.Row, .Words}, true
		// What only the store knows, before the event belongs to the connection.
		#partial switch &e in event {
		case Flow_Moved:
			s.moved_out += e.out
			s.moved_in += e.inn
			at, what = max(at, e.at), {.Row}
		case Flow_Closed: at, what = e.at, {.Row}
		case Flow_Greeted: at = e.at
		case Flow_Blocked: at = e.at
		case Flow_Placed: what = {.Row}
		case Flow_Read:
			f.is_read, e.exchange.is_unsaved = true, true
			examiner_read(s.examiner, f, &e.exchange)
			s.said_unsaved += len(e.exchange.request_body) + len(e.exchange.answer_body)
			// A search knows the first few requests.
			if len(f.exchanges) >= 3 do what = {.Row}
		case Flow_Said:
			e.chunk.is_unsaved, what = true, {.Row}
			s.said_unsaved += len(e.chunk.bytes)
			// Where requests can be taken apart, they were looked through already.
			is_worth_a_look = len(f.exchanges) == 0 && len(f.chunks) < CHUNKS_MAX && examiner_said(s.examiner, f, &e.chunk)
		}
		if !flow_apply(f, event) do return
		#partial switch e in event {
		case Flow_Moved: is_worth_a_look = was_silent || examiner_wants(s.examiner, f, e.at)
		case Flow_Named, Flow_Asked:
			if f.owner.organization == "" do f.owner = owner_by_name(f.host)
			examiner_name(s.examiner, f, at)
		case Flow_Greeted: if !had_name && f.host != "" do examiner_name(s.examiner, f, at)
		}
		if is_worth_a_look do store_judge(s, f, at)
		store_note(s, f, what)
	case Flow_Known:
		f := s.by_id[e.id]
		if f == nil || e.program == nil { if e.program != nil do program_free(e.program); return }
		store_program(s, f, e.program)
		store_judge(s, f, f.last_moved)
		store_note(s, f, {.Row, .Words})
	case Flow_Unread:
		f := s.by_id[e.id]
		if f == nil { delete(e.why); return }
		delete(f.unread)
		f.unread = e.why
		store_note(s, f)
	case Icon_Found:
		for _, p in s.programs do if p.icon == nil && p.path == e.path do p.icon = e.icon
		delete(e.path)
	case Sees:
		s.sees, s.examiner.sees_names = e, e.names
	}
	s.version += 1
}

// The record has to hear of it.
store_note :: proc(s: ^Store, f: ^Flow, what := Unsaved{.Row}) {
	if f.unsaved == {} do append(&s.unsaved, f)
	f.unsaved += what
}

// A connection from the record. What there is to say about it was said when it happened.
store_restore :: proc(s: ^Store, f: ^Flow) {
	context.allocator = s.allocator
	if f.id in s.by_id { flow_discard(f); return }
	store_add(s, f)
	examiner_meet(s.examiner, f)
}

hello_free :: proc(h: ^Hello) { if h != nil { wire_free(h); free(h) } }
question_free :: proc(q: ^Name_Question) { if q != nil { wire_free(q); free(q) } }

store_judge :: proc(s: ^Store, f: ^Flow, now: Moment) {
	context.allocator = s.allocator
	before := f.flags
	examiner_look(s.examiner, f, s.policy, now)
	if f.flags - before != {} && len(s.noticed) < NOTICED_MAX && !slice.contains(s.noticed[:], f.id) do append(&s.noticed, f.id)
}

@(private = "file")
NOTICED_MAX :: 1_000
@(private = "file")
STARTED_MAX :: 10_000

// After the rules, the lists, the pins or what counts as known changed. What is over is judged as it was then.
store_judge_all :: proc(s: ^Store, now: Moment) {
	context.allocator = s.allocator
	// What a new rule says about the past is no news, so nobody is notified of it.
	for f in s.flows do examiner_look(s.examiner, f, s.policy, f.state == .Active ? now : flow_end(f))
	s.version += 1
}

// More was learned about the program of a connection. It is the same one for all its other connections, so it changes where
// it is, and they all know more.
@(private = "file")
store_program :: proc(s: ^Store, f: ^Flow, fresh: ^Program) {
	if program_key(fresh) != program_key(f.program) { program_free(fresh); return }
	known := f.program
	fresh.icon, fresh.uses = fresh.icon != nil ? fresh.icon : known.icon, known.uses
	known^, fresh^ = fresh^, known^
	program_free(fresh)
}

store_add :: proc(s: ^Store, f: ^Flow) {
	context.allocator = s.allocator
	key := program_key(f.program)
	if known := s.programs[key]; known != nil {
		if known != f.program {
			if known.icon == nil do known.icon = f.program.icon
			program_free(f.program)
			f.program = known
		}
	} else {
		s.programs[strings.clone(key)] = f.program
	}
	f.program.uses += 1
	append(&s.flows, f)
	s.by_id[f.id] = f
	if len(s.flows) > FLOWS_MAX + FLOWS_MAX / 50 do store_prune(s, f.started)
}

// The oldest that are over go first. An open connection stays however old it is.
store_prune :: proc(s: ^Store, now: Moment) {
	context.allocator = s.allocator
	extra := len(s.flows) - FLOWS_MAX
	ends := make([dynamic]Moment, 0, len(s.flows), context.temp_allocator)
	for f in s.flows do if f.state != .Active do append(&ends, flow_end(f))
	slice.sort(ends[:])
	limit := now - FLOWS_AGE_MAX
	if extra > 0 && len(ends) > 0 {
		limit = max(limit, ends[min(extra, len(ends)) - 1])
		s.kept_since = max(s.kept_since, limit)
	}
	gone :: proc(f: ^Flow, limit: Moment) -> bool { return f.state != .Active && flow_end(f) <= limit }
	n := 0
	for f in s.unsaved do if !gone(f, limit) { s.unsaved[n] = f; n += 1 }
	resize(&s.unsaved, n)
	n = 0
	for f in s.flows {
		if gone(f, limit) {
			delete_key(&s.by_id, f.id)
			flow_free(s, f)
		} else {
			s.flows[n] = f
			n += 1
		}
	}
	resize(&s.flows, n)
	s.version += 1
}

// Every connection, also the open ones.
store_forget :: proc(s: ^Store) {
	context.allocator = s.allocator
	for f in s.flows do flow_free(s, f)
	clear(&s.flows)
	clear(&s.by_id)
	clear(&s.unsaved)
	s.said_unsaved = 0
	clear(&s.noticed)
	examiner_forget(s.examiner)
	s.version += 1
}

@(private = "file")
mute_key :: proc(flag: Flag, app_id: string) -> string {
	return strings.concatenate({flag_code(flag), "|", app_id}, context.temp_allocator)
}

// What the settings file calls them. They stay the same when the enum changes.
flag_code :: proc(f: Flag) -> string {
	switch f {
	case .Odd_Place: return "place"
	case .On_Schedule: return "schedule"
	case .Sent_More: return "sent"
	case .Not_Encrypted: return "open"
	case .Bare_Address: return "address"
	case .Unusual_Port: return "port"
	case .Unsigned: return "unsigned"
	case .Ad_Hoc: return "adhoc"
	case .First_Time: return "first"
	case .Tracker: return "tracker"
	case .Harmful: return "harmful"
	case .Rule_Matched: return "rule"
	case .Secret_Sent: return "secret"
	case .Private_Lookups: return "private"
	case .Lookup_Tunnel: return "tunnel"
	case .Odd_Name: return "random"
	case .File_Changed: return "changed"
	case .Odd_Greeting: return "greeting"
	case .Odd_Certificate: return "certificate"
	case .Downloaded: return "downloaded"
	case .Just_Made: return "new"
	case .Hidden_Name: return "hidden"
	case .Around_VPN: return "vpn"
	case .Injected: return "injected"
	}
	return ""
}

store_is_muted :: proc(s: ^Store, flag: Flag, app_id: string) -> bool { return len(s.muted) > 0 && s.muted[mute_key(flag, app_id)] }

store_mute :: proc(s: ^Store, flag: Flag, app_id: string, is_muted: bool) {
	key := mute_key(flag, app_id)
	if is_muted {
		if len(s.muted) < MUTED_MAX && key not_in s.muted do s.muted[strings.clone(key, s.allocator)] = true
	} else {
		old, _ := delete_key(&s.muted, key)
		delete(old, s.allocator)
	}
	s.version += 1
}
