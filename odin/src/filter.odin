package ice

import "core:fmt"
import "core:strings"
import "core:sync"

// Decides about every connection on this computer, and says what happened to it.
//
// It knows nothing about how a system lets Ice see connections: whoever does asks it, and passes the answers on. So all of it
// can be tested without installing anything. What it promises:
//
// - While only watching, no connection is ever dropped, paused or held back.
// - While rules are enforced, a connection is checked when it opens, and again as soon as it says which name it wants. Its
//   first bytes stay here until that name is known, however small the pieces they come in.
// - A question to the reader ends by itself. Without an answer the connection goes on, but the rules still count.
// - Changed rules hold for what is open, too.
// - Nothing is remembered for longer than the connection lasts.
//
// One thread owns it, the one that gets the packets. So there is no lock, and events are in order. What others want from it
// reaches that thread by mail (filter_host.odin). Only the counts can be read from anywhere.

ANSWER_HOLDS :: 300 // seconds for the same app, place and port
// How long first bytes are held back. Held bytes fill the app's send buffer, and an app that sends one small piece at a time
// waits for each to be answered, so both sides would wait for ever. No server gets a complete greeting for a blocked name
// however short this is, because the rules are asked before the last piece leaves. So it is no longer than what nobody notices.
LONGEST_HOLD :: 0.25
FIRST_LOOK :: 4_096 // kept of a plain request, and of an answer to a lookup
DATAGRAMS_MAX :: 4 // looked at for the name in HTTP/3
TRACKED_MAX :: 32_768 // only in case the system ever forgets to say that a connection closed
ANSWERS_WAITING_MAX :: 1_024
HTTP3_REASON :: "Switched from HTTP/3 for reading"

// A connection that is about to open. The texts and the program stay the caller's.
Filter_Start :: struct {
	id:                      u64,
	program:                 ^Program,
	host:                    string, // the name the app gave the system, when it gave one
	local, remote:           Address,
	local_port, remote_port: u16,
	transport:               Transport,
	is_inbound:              bool,
	was_open:                bool, // it was there before Ice began to look
	network:                 string, // the interface, "" when the system doesn't say
	is_vpn:                  bool,
	// The system couldn't hold it and has turned it away already, so all that is decided is what happens to the next try.
	is_refused:              bool,
}

Open_Verdict :: enum u8 {
	Allow, // Nothing of it has to be shown
	Drop,
	Pause, // Nothing moves until `resumes` is called for it
	Look, // Show what the app sends first (`filter_sent`). On port 53 also what comes back
}

Data_Verdict :: enum u8 {
	Allow, // Everything from here on passes, also what was held
	Drop,
	Hold, // Keep these bytes, and show the next ones
	Pass, // Let go of what was held and of these, and show the next ones
}

// Where the answers that nobody asked for go. None of these may call the filter.
Filter_Outlet :: struct {
	data:     rawptr,
	tells:    proc(data: rawptr, event: Event), // the receiver owns it
	asks:     proc(data: rawptr, ask: Ask), // the receiver owns it (`wire_free`)
	ask_ends: proc(data: rawptr, id: u64),
	resumes:  proc(data: rawptr, id: u64, verdict: Open_Verdict, is_read: bool), // goes on with one that was paused
	lets_go:  proc(data: rawptr, id: u64), // of first bytes that were held for long enough
	cuts:     proc(data: rawptr, id: u64), // ends an open one, because of a new rule
}

Filter_Rules :: struct {
	firewall: Firewall_Policy,
	reading:  Reading_Policy,
	can_read: bool, // whoever reads along is there
}

@(private = "file")
Stage :: enum u8 {
	Paused, // the reader is asked
	Waiting, // for its first bytes
	Reading, // them
	Settled,
}

@(private = "file")
Tracked :: struct {
	using start: Filter_Start, // its own copies
	stage:       Stage,
	known_host:  string, // the best name there is, owned
	due:         f64, // when its question ends or its bytes are let go, 0: nothing is due
	is_read:     bool,
	must_name:   bool, // it only goes on when its name allows it
	is_held:     bool,
	reader:      Opening_Reader,
	quic:        ^Quic_Reader,
	datagrams:   int,
	answer:      [dynamic]u8, // of a name server over TCP
	is_answered: bool,
	asks_about:  string, // the key of the question, owned
	out, inn:    u64,
	used:        u64,
}

Flow_Filter :: struct {
	outlet:   Filter_Outlet,
	readers:  Filter_Readers,
	rules:    Filter_Rules,
	lookups:  Lookups,
	tracked:  map[u64]^Tracked,
	waiting:  map[u64]bool, // those for which something is due
	answered: Recent(string, f64), // questions that were answered, and until when that holds
	next_due: f64, // 0: nothing is
	clock:    u64,
	is_somebody_there: bool,
	open, blocked: int, // atomic
}

filter_make :: proc(outlet: Filter_Outlet, readers: Filter_Readers) -> ^Flow_Filter {
	f := new(Flow_Filter)
	f.outlet, f.readers = outlet, readers
	f.lookups = lookups_make()
	f.answered.limit = ANSWERS_WAITING_MAX
	f.answered.drops = proc(key: string, _: f64) { delete(key) }
	f.rules.firewall.mode = .Watch
	return f
}

filter_free :: proc(f: ^Flow_Filter) {
	for _, t in f.tracked do tracked_free(t)
	delete(f.tracked)
	delete(f.waiting)
	recent_free(&f.answered)
	lookups_free(&f.lookups)
	rules_free(&f.rules)
	free(f)
}

@(private = "file")
rules_free :: proc(r: ^Filter_Rules) {
	wire_free(&r.firewall)
	wire_free(&r.reading)
}

@(private = "file")
tracked_free :: proc(t: ^Tracked) {
	program_free(t.program)
	delete(t.host)
	delete(t.known_host)
	delete(t.network)
	delete(t.asks_about)
	delete(t.answer)
	opening_reader_free(&t.reader)
	// The reader's memory is its own; what holds it was made here.
	if t.quic != nil { quic_reader_free(t.quic); free(t.quic) }
	free(t)
}

// Whether anything can be dropped, held or sent another way. Otherwise it is enough to be told about connections.
filter_acts :: proc(r: Filter_Rules) -> bool { return r.firewall.mode != .Watch || r.can_read && reading_has_targets(r.reading) }

filter_is_open :: proc(f: ^Flow_Filter, id: u64) -> bool { return id in f.tracked }

// ── Opening ──

// `at` counts seconds on a clock that never jumps, `now` is the time of day.
filter_open :: proc(f: ^Flow_Filter, start: Filter_Start, at: f64, now: Moment) -> (verdict: Open_Verdict, is_read: bool) {
	if len(f.tracked) >= TRACKED_MAX do filter_thin(f, now)
	t := new(Tracked)
	t.start = start
	t.program = program_clone(start.program)
	t.host, t.network = strings.clone(start.host), strings.clone(start.network)
	name := lookups_find(&f.lookups, t.remote, lookup_app(t.program), now)
	t.known_host = strings.clone(t.host != "" ? t.host : name != nil ? name.host : "")
	verdict = filter_decide_opening(f, t, at, now, true)
	if t.is_refused && verdict != .Pause { tracked_free(t); return verdict, false }
	switch verdict {
	case .Drop: tracked_free(t); return .Drop, false
	case .Allow, .Look, .Pause:
		f.clock += 1
		t.used = f.clock
		f.tracked[t.id] = t
		sync.atomic_store(&f.open, len(f.tracked))
	}
	if verdict == .Pause do filter_ask(f, t, now)
	return verdict, t.is_read
}

// Says so when it is blocked or begins. The caller tracks it, or lets it go.
@(private = "file")
filter_decide_opening :: proc(f: ^Flow_Filter, t: ^Tracked, at: f64, now: Moment, may_ask: bool) -> Open_Verdict {
	r := &f.rules
	t.must_name = false
	if r.firewall.mode != .Watch {
		decision, may_change := filter_decide(f, t, t.known_host, now)
		if decision.is_drop {
			// Its name isn't known yet, and with it the answer could be yes. Until then it may reach the server, and say nothing.
			if !(may_change && t.known_host == "" && is_outgoing_tcp(t)) {
				filter_say_blocked(f, t, decision, now)
				return .Drop
			}
			t.must_name = true
		} else if may_ask && f.is_somebody_there && policy_asks(&r.firewall, {t.program, t.known_host, nil, t.remote, t.remote_port, t.transport, t.is_inbound}, decision) {
			// Only an outgoing connection to somewhere outside is worth a question, and only while someone can answer it. Everything
			// else may depend on being quick: calls, games, the local network.
			key := filter_question(t)
			until := recent_get(&f.answered, key)
			if until == nil || until^ <= at {
				t.stage, t.asks_about = .Paused, strings.clone(key)
				filter_due(f, t, at + ASK_SECONDS)
				return .Pause
			}
		}
	}
	if is_quic(t) && t.known_host != "" && filter_turns_away(f, t, t.known_host) {
		filter_say_switched(f, t, now)
		return .Drop
	}
	if t.is_refused do return .Allow
	t.is_read = r.can_read && is_outgoing_tcp(t) && !address_is_loopback(t.remote) && !t.was_open && reading_wants(r.reading, t.program, t.known_host, t.remote_port)
	f.outlet.tells(f.outlet.data, flow_begin(f, t, now))
	looks := t.was_open ? false : filter_looks(f, t)
	t.stage = looks ? .Waiting : .Settled
	return looks ? .Look : .Allow
}

// Incoming connections, calls, games and everything else that isn't a web request or a lookup pass at once.
@(private = "file")
filter_looks :: proc(f: ^Flow_Filter, t: ^Tracked) -> bool {
	if t.is_inbound do return false
	if t.transport == .TCP || t.remote_port == 53 do return true
	if t.remote_port != 443 do return false
	if f.rules.reading.names_in_http3 do return true
	if !f.rules.can_read || !address_is_outside(t.remote) || t.known_host != "" do return false
	_, may := reading_turns_away(f.rules.reading, t.program, "")
	return may
}

@(private = "file")
is_outgoing_tcp :: proc(t: ^Tracked) -> bool { return !t.is_inbound && t.transport == .TCP }
@(private = "file")
is_quic :: proc(t: ^Tracked) -> bool { return !t.is_inbound && t.transport == .UDP && t.remote_port == 443 }
@(private = "file")
filter_turns_away :: proc(f: ^Flow_Filter, t: ^Tracked, host: string) -> bool {
	if !f.rules.can_read || !is_quic(t) || !address_is_outside(t.remote) do return false
	yes, _ := reading_turns_away(f.rules.reading, t.program, host)
	return yes
}

@(private = "file")
filter_decide :: proc(f: ^Flow_Filter, t: ^Tracked, host: string, now: Moment) -> (Decision, bool) {
	// The only thing read from a file while a connection waits, and only when an Allow is about this very program.
	if f.readers.needs_signer(&f.rules.firewall, t.program, now) do f.readers.identify(t.program, true)
	name := lookups_find(&f.lookups, t.remote, lookup_app(t.program), now)
	return f.readers.decide(&f.rules.firewall, {t.program, host, name != nil ? name.aliases : nil, t.remote, t.remote_port, t.transport, t.is_inbound}, now)
}

@(private = "file")
flow_begin :: proc(f: ^Flow_Filter, t: ^Tracked, now: Moment) -> ^Flow {
	flow := new(Flow)
	flow.id, flow.started, flow.last_moved = t.id, now, now
	flow.program = program_clone(t.program)
	flow.host = strings.clone(t.known_host)
	flow.local, flow.remote, flow.local_port, flow.remote_port = t.local, t.remote, t.local_port, t.remote_port
	flow.transport, flow.is_inbound, flow.was_open = t.transport, t.is_inbound, t.was_open
	flow.network, flow.is_vpn = strings.clone(t.network), t.is_vpn
	if name := lookups_find(&f.lookups, t.remote, lookup_app(t.program), now); name != nil && !t.is_inbound {
		flow.lookup = name.lookup
		flow.cnames = make([]string, len(name.aliases))
		for a, i in name.aliases do flow.cnames[i] = strings.clone(a)
	}
	return flow
}

@(private = "file")
filter_blocker :: proc(d: Decision) -> string { return strings.clone(d.rule_name != "" ? d.rule_name : "Blocked") }

@(private = "file")
filter_say_blocked :: proc(f: ^Flow_Filter, t: ^Tracked, d: Decision, now: Moment) {
	sync.atomic_add(&f.blocked, 1)
	flow := flow_begin(f, t, now)
	flow.state, flow.ended, flow.blocked_by = .Blocked, now, filter_blocker(d)
	f.outlet.tells(f.outlet.data, flow)
}

@(private = "file")
filter_say_switched :: proc(f: ^Flow_Filter, t: ^Tracked, now: Moment) {
	flow := flow_begin(f, t, now)
	flow.state, flow.ended, flow.blocked_by, flow.is_switched = .Blocked, now, strings.clone(HTTP3_REASON), true
	f.outlet.tells(f.outlet.data, flow)
}

// ── What is said first ──

// What the app sent. `offset` counts from the start of the connection, or is 0 for a datagram.
filter_sent :: proc(f: ^Flow_Filter, id: u64, bytes: []u8, offset: int, at: f64, now: Moment) -> Data_Verdict {
	t := f.tracked[id]
	if t == nil || t.stage == .Settled do return .Allow
	if t.stage == .Paused do return .Hold
	end := u64(offset + len(bytes))
	if t.transport == .UDP {
		if !is_quic(t) do return filter_finish(f, t, {}, end, now)
		if t.quic == nil do t.quic = new(Quic_Reader)
		t.datagrams += 1
		hello, wants_more := f.readers.quic(t.quic, bytes)
		// Half a greeting opens nothing, so it can go. The rules are checked before the other half does.
		if hello == nil && wants_more && t.datagrams < DATAGRAMS_MAX { t.stage = .Reading; return .Pass }
		return filter_finish(f, t, {hello = hello, host = hello != nil ? strings.to_lower(hello.name) : ""}, end, now)
	}
	enforces := f.rules.firewall.mode != .Watch
	finding, wants_more := opening_reader_feed(&t.reader, &f.readers, bytes, offset)
	if !wants_more do return filter_finish(f, t, finding, end, now)
	// Nobody reads a request that isn't recorded and has no rule to pass.
	first := len(t.reader.seen) > 0 ? t.reader.seen[0] : 0x16
	if !enforces && !f.rules.reading.reads_plain && first != 0x16 do return filter_finish(f, t, {}, end, now)
	if t.stage == .Waiting {
		t.stage, t.is_held = .Reading, enforces
		if t.is_held do filter_due(f, t, at + LONGEST_HOLD)
	}
	// Bytes that were let go once aren't held again. The rules are still asked before the last ones leave.
	return t.is_held ? .Hold : .Pass
}

// What came back from a name server. Every piece goes on at once: something else may be answering on this port.
filter_received :: proc(f: ^Flow_Filter, id: u64, bytes: []u8, offset: int, now: Moment) {
	t := f.tracked[id]
	if t == nil || t.remote_port != 53 || t.is_inbound do return
	is_tcp := t.transport == .TCP
	answer := bytes
	if is_tcp {
		if t.is_answered || offset > len(t.answer) do return
		fresh := bytes[min(len(t.answer) - offset, len(bytes)):]
		append(&t.answer, ..fresh[:min(len(fresh), FIRST_LOOK - min(len(t.answer), FIRST_LOOK))])
		// Over TCP it comes with its length in front.
		if len(t.answer) < 2 || len(t.answer) < min(FIRST_LOOK, 2 + (int(t.answer[0]) << 8 | int(t.answer[1]))) do return
		t.is_answered, answer = true, t.answer[:]
	}
	question := f.readers.dns(answer, is_tcp)
	if is_tcp { delete(t.answer); t.answer = {} }
	if question == nil do return
	lookups_note(&f.lookups, question, t.remote, 0, now, lookup_app(t.program))
	f.outlet.tells(f.outlet.data, Flow_Asked{id, question})
}

// An answer that isn't a connection of its own: most systems have a name server on this computer that asks the real one.
filter_heard :: proc(f: ^Flow_Filter, bytes: []u8, server: Address, asked_at, now: Moment, app: u64) {
	question := f.readers.dns(bytes, false)
	if question == nil do return
	lookups_note(&f.lookups, question, server, asked_at, now, app)
	question_free(question)
}

// The first bytes are read. This is the last moment to stop the connection. Takes over the finding.
@(private = "file")
filter_finish :: proc(f: ^Flow_Filter, t: ^Tracked, finding: Opening_Finding, end: u64, now: Moment) -> Data_Verdict {
	finding := finding
	defer opening_finding_free(&finding)
	tell :: proc(f: ^Flow_Filter, event: Event) { f.outlet.tells(f.outlet.data, event) }
	if f.rules.firewall.mode != .Watch && (finding.host != "" || t.must_name) {
		decision, _ := filter_decide(f, t, finding.host, now)
		if decision.is_drop {
			filter_say_found(f, t, &finding, now)
			filter_block(f, t, decision, now)
			return .Drop
		}
	}
	if filter_turns_away(f, t, finding.host != "" ? finding.host : t.known_host) {
		filter_say_found(f, t, &finding, now)
		tell(f, Flow_Blocked{t.id, now, strings.clone(HTTP3_REASON), true})
		filter_forget(f, t)
		return .Drop
	}
	filter_say_moved(f, t, end, 0, now)
	is_plain := finding.is_request && f.rules.reading.reads_plain && !t.is_read
	start := is_plain ? finding.start[:min(len(finding.start), FIRST_LOOK)] : nil
	host := strings.clone(finding.host != "" ? finding.host : t.known_host, context.temp_allocator)
	filter_say_found(f, t, &finding, now)
	if is_plain {
		reader := traffic_reader_make(host, false)
		exchanges := make([dynamic]Exchange, context.temp_allocator)
		traffic_reader_feed(reader, start, true, now, &exchanges)
		traffic_reader_finish(reader, now, &exchanges)
		traffic_reader_free(reader)
		for e in exchanges do tell(f, Flow_Read{t.id, e})
		bytes := make([]u8, len(start))
		copy(bytes, start)
		tell(f, Flow_Said{t.id, {at = now, is_outbound = true, bytes = bytes}})
	}
	filter_settle(f, t)
	return .Allow
}

@(private = "file")
filter_say_found :: proc(f: ^Flow_Filter, t: ^Tracked, finding: ^Opening_Finding, now: Moment) {
	if finding.hello != nil {
		f.outlet.tells(f.outlet.data, Flow_Greeted{t.id, now, finding.hello})
		finding.hello = nil
	} else if finding.host != "" && t.known_host == "" {
		// For a plain request, a name that is already known is the better one: a Host header can say anything.
		f.outlet.tells(f.outlet.data, Flow_Named{id = t.id, host = strings.clone(finding.host)})
	}
	if finding.host != "" {
		delete(t.known_host)
		t.known_host, finding.host = finding.host, ""
	}
}

@(private = "file")
filter_settle :: proc(f: ^Flow_Filter, t: ^Tracked) {
	t.stage, t.due, t.is_held, t.must_name = .Settled, 0, false, false
	delete_key(&f.waiting, t.id)
	opening_reader_free(&t.reader)
	if t.quic != nil { quic_reader_free(t.quic); free(t.quic); t.quic = nil }
}

@(private = "file")
filter_block :: proc(f: ^Flow_Filter, t: ^Tracked, d: Decision, now: Moment) {
	sync.atomic_add(&f.blocked, 1)
	f.outlet.tells(f.outlet.data, Flow_Blocked{t.id, now, filter_blocker(d), false})
	filter_forget(f, t)
}

@(private = "file")
filter_forget :: proc(f: ^Flow_Filter, t: ^Tracked) {
	delete_key(&f.waiting, t.id)
	delete_key(&f.tracked, t.id)
	sync.atomic_store(&f.open, len(f.tracked))
	tracked_free(t)
}

// ── What the system reports ──

// How many bytes have moved in all. They count once, whether they were shown first or are reported later.
filter_moved :: proc(f: ^Flow_Filter, id: u64, out, inn: u64, now: Moment) {
	if t := f.tracked[id]; t != nil && t.stage != .Paused do filter_say_moved(f, t, out, inn, now)
}

@(private = "file")
filter_say_moved :: proc(f: ^Flow_Filter, t: ^Tracked, out, inn: u64, now: Moment) {
	new_out, new_in := out - min(out, t.out), inn - min(inn, t.inn)
	if new_out == 0 && new_in == 0 do return
	t.out += new_out
	t.inn += new_in
	f.clock += 1
	t.used = f.clock
	f.outlet.tells(f.outlet.data, Flow_Moved{t.id, now, new_out, new_in})
}

// What moved before Ice was there isn't something Ice saw, so it only counts from here.
filter_skip :: proc(f: ^Flow_Filter, id: u64, out, inn: u64) {
	if t := f.tracked[id]; t != nil do t.out, t.inn = max(t.out, out), max(t.inn, inn)
}

filter_closed :: proc(f: ^Flow_Filter, id: u64, out, inn: u64, now: Moment) {
	t := f.tracked[id]
	if t == nil do return
	if t.stage == .Paused {
		// The app has given up while the reader was thinking. It never opened.
		f.outlet.ask_ends(f.outlet.data, id)
	} else {
		filter_say_moved(f, t, out, inn, now)
		f.outlet.tells(f.outlet.data, Flow_Closed{id, now})
	}
	filter_forget(f, t)
}

// The quarter that moved longest ago goes, all in one step.
@(private = "file")
filter_thin :: proc(f: ^Flow_Filter, now: Moment) {
	uses := Recent(u64, bool){limit = TRACKED_MAX}
	defer recent_free(&uses)
	for id, t in f.tracked do if t.stage == .Settled do uses.entries[id] = {true, t.used}
	before := make([dynamic]u64, 0, len(uses.entries), context.temp_allocator)
	for id in uses.entries do append(&before, id)
	recent_keep(&uses, len(uses.entries) - TRACKED_MAX / 4)
	for id in before do if id not_in uses.entries do filter_closed(f, id, 0, 0, now)
}

// ── Questions ──

@(private = "file")
filter_question :: proc(t: ^Tracked) -> string {
	app := t.program.path != "" ? t.program.path : t.program.name
	return fmt.tprintf("%s|%s|%d", app, t.known_host != "" ? t.known_host : address_text(t.remote), t.remote_port)
}

@(private = "file")
filter_ask :: proc(f: ^Flow_Filter, t: ^Tracked, now: Moment) {
	f.outlet.asks(f.outlet.data, {t.id, program_clone(t.program), strings.clone(t.known_host), t.remote, t.remote_port, now, now + ASK_SECONDS})
}

// The app adds the rule itself when the answer should be remembered.
filter_answer :: proc(f: ^Flow_Filter, id: u64, allows: bool, at: f64, now: Moment) {
	t := f.tracked[id]
	if t == nil || t.stage != .Paused do return
	if !allows {
		f.outlet.ask_ends(f.outlet.data, id)
		filter_say_blocked(f, t, {rule_name = "Ask Mode (User Denied)"}, now)
		filter_forget(f, t)
		f.outlet.resumes(f.outlet.data, id, .Drop, false)
		return
	}
	key := strings.clone(t.asks_about, context.temp_allocator)
	filter_note_answer(f, key, at)
	// An app often opens several connections to the same place at once. One answer is enough for all of them.
	for other in filter_paused(f) do if f.tracked[other].asks_about == key do filter_go_on(f, f.tracked[other], at, now)
}

@(private = "file")
filter_note_answer :: proc(f: ^Flow_Filter, key: string, at: f64) {
	if until := recent_get(&f.answered, key); until != nil do until^ = at + ANSWER_HOLDS
	else do recent_add(&f.answered, strings.clone(key), at + ANSWER_HOLDS)
}

@(private = "file")
filter_paused :: proc(f: ^Flow_Filter) -> []u64 {
	ids := make([dynamic]u64, context.temp_allocator)
	for id in f.waiting do if f.tracked[id].stage == .Paused do append(&ids, id)
	return ids[:]
}

// Its question is over. The connection goes on if the rules let it, as they are now.
@(private = "file")
filter_go_on :: proc(f: ^Flow_Filter, t: ^Tracked, at: f64, now: Moment) {
	id := t.id
	delete_key(&f.waiting, id)
	t.due = 0
	delete(t.asks_about)
	t.asks_about = ""
	f.outlet.ask_ends(f.outlet.data, id)
	verdict := filter_decide_opening(f, t, at, now, false)
	is_read := t.is_read
	if verdict == .Drop || t.is_refused do filter_forget(f, t)
	f.outlet.resumes(f.outlet.data, id, verdict, is_read)
}

// ── Changes from outside ──

// Takes over the rules. What they block is cut at once, also when it is open already.
filter_use :: proc(f: ^Flow_Filter, rules: Filter_Rules, at: f64, now: Moment) {
	rules_free(&f.rules)
	f.rules = rules
	mode := rules.firewall.mode
	for id in filter_paused(f) {
		t := f.tracked[id]
		decision, _ := filter_decide(f, t, t.known_host, now)
		if mode != .Ask || decision.rule != 0 || decision.has_list || decision.is_drop do filter_go_on(f, t, at, now)
	}
	if mode == .Watch {
		// Nothing is held while only watching.
		for id in filter_held(f) do filter_release(f, f.tracked[id], now)
		return
	}
	ids := make([dynamic]u64, 0, len(f.tracked), context.temp_allocator)
	for id, t in f.tracked do if t.stage != .Paused do append(&ids, id)
	for id in ids {
		t := f.tracked[id]
		decision, may_change := filter_decide(f, t, t.known_host, now)
		if !decision.is_drop do continue
		if may_change && t.known_host == "" && is_outgoing_tcp(t) && t.stage != .Settled { t.must_name = true; continue }
		filter_block(f, t, decision, now)
		f.outlet.cuts(f.outlet.data, id)
	}
}

// Whether somebody is there to be asked.
filter_somebody :: proc(f: ^Flow_Filter, is_there: bool, at: f64, now: Moment) {
	f.is_somebody_there = is_there
	if !is_there do for id in filter_paused(f) do filter_go_on(f, f.tracked[id], at, now)
}

// The filter is switched off. Everything goes on without it.
filter_stop :: proc(f: ^Flow_Filter, now: Moment) {
	for id in filter_paused(f) {
		t := f.tracked[id]
		f.outlet.ask_ends(f.outlet.data, id)
		if !t.is_refused do f.outlet.tells(f.outlet.data, flow_begin(f, t, now))
		t.stage = .Settled
		f.outlet.resumes(f.outlet.data, id, .Allow, false)
		if t.is_refused do filter_forget(f, t)
	}
	for id in filter_held(f) do f.outlet.lets_go(f.outlet.data, id)
	ids := make([dynamic]u64, 0, len(f.tracked), context.temp_allocator)
	for id in f.tracked do append(&ids, id)
	// Nobody will say when these end. The next look finds the ones that are still there.
	for id in ids do filter_closed(f, id, 0, 0, now)
	f.next_due = 0
}

// ── Time ──

@(private = "file")
filter_due :: proc(f: ^Flow_Filter, t: ^Tracked, due: f64) {
	t.due = due
	f.waiting[t.id] = true
	if f.next_due == 0 || due < f.next_due do f.next_due = due
}

@(private = "file")
filter_held :: proc(f: ^Flow_Filter) -> []u64 {
	ids := make([dynamic]u64, context.temp_allocator)
	for id in f.waiting do if t := f.tracked[id]; t.is_held do append(&ids, id)
	return ids[:]
}

@(private = "file")
filter_release :: proc(f: ^Flow_Filter, t: ^Tracked, now: Moment) {
	t.is_held, t.due = false, 0
	delete_key(&f.waiting, t.id)
	f.outlet.lets_go(f.outlet.data, t.id)
}

// Ends questions that nobody answered, and lets go of bytes that were held for too long. Call it when `next_due` has come.
filter_wake :: proc(f: ^Flow_Filter, at: f64, now: Moment) {
	if f.next_due == 0 || f.next_due > at do return
	due := make([dynamic]u64, context.temp_allocator)
	for id in f.waiting do if f.tracked[id].due <= at do append(&due, id)
	for id in due {
		t := f.tracked[id]
		if t == nil do continue
		if t.stage == .Paused {
			// A question that ran out holds as long as an answer. Otherwise a program that keeps trying would wait each time.
			filter_note_answer(f, t.asks_about, at)
			filter_go_on(f, t, at, now)
		} else if t.must_name {
			// Letting go of these would tell the server what no rule allows.
			decision, _ := filter_decide(f, t, "", now)
			filter_block(f, t, decision, now)
			f.outlet.cuts(f.outlet.data, id)
		} else {
			filter_release(f, t, now)
		}
	}
	f.next_due = 0
	for id in f.waiting do if d := f.tracked[id].due; f.next_due == 0 || d < f.next_due do f.next_due = d
}

// The best name there is for it so far. It lives until something else happens to the connection.
filter_name_of :: proc(f: ^Flow_Filter, id: u64) -> string { return id in f.tracked ? f.tracked[id].known_host : "" }
