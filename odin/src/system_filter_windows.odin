package ice

import "base:runtime"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import win "core:sys/windows"
import "core:time"

// Blocking on Windows without a driver. Nothing can be held while somebody thinks, so the rules are handed over beforehand,
// as filters (filter_plan.odin) that Windows checks by itself (filter_engine_windows.odin). Which name led to which address
// comes from Windows' own notes about lookups (filter_trace_windows.odin). What is open, and how much it moves, comes from
// the monitor, as it does without the service.
//
// Asking works the other way round here: something new is refused first, then the reader is asked, and the program's next try
// gets through.
//
// What gets past this, because a filter knows addresses and no names:
//
// - A program that looks up names by itself, over HTTPS for example, as browsers can be told to do. Rules about a program, an
//   address or a port hold for it. Rules about a site and the lists don't.
// - The first connection after a fresh lookup. The program has the address before Ice hears of it, and may connect in
//   between. Ice ends that connection at once, but the first bytes can have left. Later ones are refused for as long as the
//   address is remembered.
// - A program that keeps an address for longer than that without looking again.
//
// The other way round, two sites at one address can't be told apart for one program: what it looked up last counts.

NAMES_KEPT :: 10_000
@(private = "file")
HEARD_MAX :: 50_000 // that wait for this thread. What comes then is lost, and the next look at the connections finds most of it
@(private = "file")
SAME_REFUSAL :: 30 // seconds. Windows says it again for each packet
@(private = "file")
NAME_IS_LATE :: 0.08 // seconds. The word about a refusal can be here before the one about the lookup that led to it
@(private = "file")
NAME_IS_CALM :: 1.2 // the same while nothing depends on names, and Windows hands over its notes once a second
@(private = "file")
PROGRAM_IS_FRESH :: 10
@(private = "file")
CUT_HOLDS :: 60

@(private = "file")
Looked_Up :: struct { pid: i32, bytes: []u8, at: Moment }
@(private = "file")
Program_Started :: struct { pid: i32, path: string }
@(private = "file")
Heard :: union { Engine_Refusal, Looked_Up, Program_Started, Event } // they own their texts

@(private = "file")
Name_Key :: struct { app: u64, address: Address }
@(private = "file")
Open :: struct {
	key:        Conn_Key,
	program:    ^Program,
	host:       string, // owned
	is_likely:  bool, // the name is from an earlier lookup, and one that led here may still be on its way
	started:    Moment,
	is_inbound: bool,
}
@(private = "file")
Question :: struct { id: u64, path, host: string, address: Address, port: u16 }
@(private = "file")
Late :: struct { refusal: Engine_Refusal, due: f64 }
@(private = "file")
Unsure :: struct { id: u64, due: f64 }
@(private = "file")
Cut :: struct { filter: Plan_Filter, until: f64 }
@(private = "file")
Known :: struct { program: ^Program, at: f64 }

@(private = "file")
Blocking :: struct {
	allocator: runtime.Allocator,
	engine:    Filter_Engine,
	trace:     Filter_Trace,
	monitor:   ^Monitor,
	wakes:     sync.Sema,
	is_awake:  bool, // atomic: somebody has knocked, and once is enough
	mutex:     sync.Mutex, // for the next one
	heard:     [dynamic]Heard,

	// The rest belongs to the filter's thread.
	processes: Recent(i32, string),
	paths:     Recent(string, string), // how the kernel writes a path, and how everybody else does
	programs:  Recent(string, Known),
	signers:   Recent(string, Signer),
	names:     Recent(Name_Key, Plan_Name),
	flows:     map[u64]^Open,
	ids:       map[Conn_Key]u64,
	told:      Recent(Conn_Key, f64), // what was said to be blocked
	gone:      Recent(u64, Plan_Filter), // filters that were taken away
	lets:      [dynamic]Plan_Let,
	asked:     [dynamic]Question,
	late:      [dynamic]Late,
	unsure:    [dynamic]Unsure, // open ones whose name may still be on its way
	cuts:      [dynamic]Cut,
	wants_programs: bool, // a filter is missing until some program starts
	is_stale:  bool, // the filters no longer say what the rules do
	until:     Moment, // when they won't, 0: that isn't known
	asks:      bool,
	relays:    string, // owned
	problem:   string, // owned
}

system_filter :: proc() -> System_Filter {
	return {
		opens = blocking_open,
		waits = blocking_wait,
		// The thread can still be on its way to `opens`. Then it reads its mail right after it.
		wakes = proc(h: ^Filter_Host) { if w := cast(^Blocking)sync.atomic_load(&h.state); w != nil do blocking_knock(w) },
		changes = proc(h: ^Filter_Host) -> string {
			w := cast(^Blocking)h.state
			monitor_watched(w.monitor, h.is_watched)
			w.is_stale = true
			blocking_use(h, w)
			if .Block in h.can do for id in blocking_ids(w) do blocking_check(h, w, id)
			return ""
		},
		resumes = blocking_resume,
		// Nothing of the core's is ever open here: it only knows about questions.
		lets_go = proc(h: ^Filter_Host, id: u64) {},
		cuts = proc(h: ^Filter_Host, id: u64) {},
		closes = blocking_close,
	}
}

// ── Beginning and end ──

@(private = "file")
blocking_open :: proc(h: ^Filter_Host) -> (can: Abilities, problem: string) {
	w := new(Blocking)
	w.allocator = context.allocator
	w.processes.limit, w.processes.drops = 8_192, proc(_: i32, path: string) { delete(path) }
	w.paths.limit, w.paths.drops = 2_048, proc(from: string, to: string) { delete(from); delete(to) }
	w.programs.limit, w.programs.drops = 256, proc(path: string, k: Known) { delete(path); program_free(k.program) }
	w.signers.limit, w.signers.drops = 1_024, proc(key: string, s: Signer) { s := s; delete(key); wire_free(&s) }
	w.names.limit, w.names.drops = NAMES_KEPT, proc(_: Name_Key, n: Plan_Name) { delete(n.path); delete(n.host) }
	w.told.limit = 4_096
	w.gone.limit, w.gone.drops = 4_096, proc(_: u64, f: Plan_Filter) { delete(f.path); delete(f.name) }
	sync.atomic_store(&h.state, rawptr(w))

	can = {.Capture, .Names, .Amounts}
	// The programs that run already. The trace tells of each that starts from here on.
	w.trace = {data = w, looked_up = blocking_looked_up, started = blocking_started}
	has_names := filter_trace_open(&w.trace)
	blocking_list_processes(w)
	problem = filter_engine_open(&w.engine)
	if problem == "" {
		can += {.Block}
		if has_names do can += {.Block_Sites}
		else do problem = "Windows doesn’t tell Ice which names programs look up, so rules about sites and the lists don’t hold."
		// Without a word about what was refused there is nothing to ask about.
		if filter_engine_listen(&w.engine, blocking_refused, w) do can += {.Ask_First}
		else do problem = "Windows doesn’t tell Ice what it blocks, so blocked connections don’t show."
	}
	filter_talks("begins", can, "names", has_names, w.trace, problem)
	w.monitor = monitor_start(0, 0, gives = proc(data: rawptr, events: []Event) {
		w := cast(^Blocking)data
		for event in events do #partial switch e in event {
		// Neither can travel: a picture is drawn by the window, and what the service sees is in what it says it can do.
		case Icon_Found: event_free(event)
		case Sees:
		case: if !blocking_hear(w, event) do event_free(event)
		}
	}, gives_to = w)
	return
}

@(private = "file")
blocking_close :: proc(h: ^Filter_Host) {
	w := cast(^Blocking)h.state
	// First everybody who could still call.
	monitor_stop(w.monitor)
	filter_trace_close(&w.trace)
	filter_engine_close(&w.engine)
	for &heard in w.heard do heard_free(&heard)
	delete(w.heard)
	for l in w.late do delete(l.refusal.path)
	delete(w.late)
	delete(w.unsure)
	for _, o in w.flows do open_free(o)
	delete(w.flows)
	delete(w.ids)
	for l in w.lets { delete(l.path); delete(l.host) }
	delete(w.lets)
	for q in w.asked { delete(q.path); delete(q.host) }
	delete(w.asked)
	delete(w.cuts)
	recent_free(&w.processes); recent_free(&w.paths); recent_free(&w.programs); recent_free(&w.signers)
	recent_free(&w.names); recent_free(&w.told); recent_free(&w.gone)
	delete(w.relays)
	delete(w.problem)
	free(w)
}

@(private = "file")
open_free :: proc(o: ^Open) {
	program_free(o.program)
	delete(o.host)
	free(o)
}

@(private = "file")
heard_free :: proc(heard: ^Heard) {
	switch e in heard {
	case Engine_Refusal: delete(e.path)
	case Looked_Up: delete(e.bytes)
	case Program_Started: delete(e.path)
	case Event: event_free(e)
	}
}

// ── From other threads ──

@(private = "file")
blocking_knock :: proc(w: ^Blocking) { if !sync.atomic_exchange(&w.is_awake, true) do sync.sema_post(&w.wakes) }

@(private = "file")
blocking_hear :: proc(w: ^Blocking, heard: Heard) -> bool {
	{
		sync.guard(&w.mutex)
		if len(w.heard) >= HEARD_MAX do return false
		if w.heard.allocator.procedure == nil do w.heard.allocator = w.allocator
		append(&w.heard, heard)
	}
	blocking_knock(w)
	return true
}

@(private = "file")
blocking_looked_up :: proc(data: rawptr, pid: i32, bytes: []u8, at: Moment) {
	w := cast(^Blocking)data
	if len(bytes) > LOOKUP_EVENT_MAX do return
	copied := slice.clone(bytes, w.allocator)
	if !blocking_hear(w, Looked_Up{pid, copied, at}) do delete(copied, w.allocator)
}

@(private = "file")
blocking_started :: proc(data: rawptr, pid: i32, path: string) {
	w := cast(^Blocking)data
	copied := strings.clone(path, w.allocator)
	if !blocking_hear(w, Program_Started{pid, copied}) do delete(copied, w.allocator)
}

@(private = "file")
blocking_refused :: proc(data: rawptr, r: Engine_Refusal) {
	w := cast(^Blocking)data
	r := r
	r.path = strings.clone(r.path, w.allocator)
	if !blocking_hear(w, r) do delete(r.path, w.allocator)
}

// ── The filter's thread ──

@(private = "file")
blocking_wait :: proc(h: ^Filter_Host, seconds: f64) {
	w := cast(^Blocking)h.state
	// Nobody says so when a window comes or goes, so this looks each time.
	if blocking_asks(h) != w.asks || blocking_relays(h) != w.relays do w.is_stale = true
	blocking_use(h, w)
	at := host_clock()
	rest := seconds < 0 ? f64(3_600) : seconds
	if w.until > 0 do rest = min(rest, w.until - now_moment())
	for l in w.late do rest = min(rest, l.due - at)
	for c in w.cuts do rest = min(rest, c.until - at)
	for u in w.unsure do rest = min(rest, u.due - at)
	if rest > 0 do sync.sema_wait_with_timeout(&w.wakes, time.Duration(rest * 1e9))
	sync.atomic_store(&w.is_awake, false)

	heard: [dynamic]Heard
	{
		sync.guard(&w.mutex)
		heard, w.heard = w.heard, {}
	}
	defer delete(heard)
	// Names first: what was refused or opened in the same moment may be about one of them.
	for &e in heard do #partial switch &e in e {
	case Program_Started: blocking_note_process(w, e.pid, path_of_kernel(w, e.path))
	case Looked_Up: blocking_learn(h, w, e)
	}
	for &e in heard {
		switch &x in e {
		case Engine_Refusal: blocking_refusal(h, w, x, host_clock(), false)
		case Event: blocking_event(h, w, x); continue // that one keeps it, or passes it on
		case Looked_Up, Program_Started:
		}
		heard_free(&e)
	}
	at = host_clock()
	for i := 0; i < len(w.late); {
		if w.late[i].due > at { i += 1; continue }
		l := w.late[i]
		ordered_remove(&w.late, i)
		blocking_refusal(h, w, l.refusal, at, true)
		delete(l.refusal.path)
	}
	for i := 0; i < len(w.unsure); {
		if w.unsure[i].due > at { i += 1; continue }
		id := w.unsure[i].id
		unordered_remove(&w.unsure, i)
		if o := w.flows[id]; o != nil && o.host == "" do blocking_give_name(h, w, id, o, now_moment(), true)
	}
	for i := 0; i < len(w.cuts); {
		if w.cuts[i].until > at { i += 1; continue }
		unordered_remove(&w.cuts, i)
		w.is_stale = true
	}
	blocking_use(h, w)
	sync.atomic_store(&h.filter.open, len(w.flows))
}

@(private = "file")
blocking_asks :: proc(h: ^Filter_Host) -> bool { return h.filter.is_somebody_there && .Ask_First in h.can && h.filter.rules.firewall.mode == .Ask }

// The window reads along for others, and it has asked the rules for each of them. It is whoever talks to the service.
@(private = "file")
blocking_relays :: proc(h: ^Filter_Host) -> string { return reading_has_targets(h.reading) ? cable_client_path() : "" }

// Makes the filters say what the rules say now. Most of the time they do already.
@(private = "file")
blocking_use :: proc(h: ^Filter_Host, w: ^Blocking) {
	now := now_moment()
	if .Block not_in h.can || !w.is_stale && (w.until == 0 || now < w.until) do return
	policy := &h.filter.rules.firewall
	w.is_stale, w.asks = false, blocking_asks(h)
	for i := 0; i < len(w.lets); {
		if w.lets[i].until > now && policy.mode == .Ask { i += 1; continue }
		delete(w.lets[i].path); delete(w.lets[i].host)
		unordered_remove(&w.lets, i)
	}
	names := make([dynamic]Plan_Name, context.temp_allocator)
	if policy.mode != .Watch do for _, n in w.names.entries do append(&names, n.value)
	slice.sort_by(names[:], proc(a, b: Plan_Name) -> bool { return a.at > b.at })
	delete(w.relays)
	w.relays = strings.clone(blocking_relays(h))
	plan := plan_make({policy = policy, names = names[:], programs = blocking_signed(w, policy), lets = w.lets[:], asks = w.asks, relays = w.relays, now = now})
	for c in w.cuts do append(&plan.filters, c.filter)
	w.until = plan.until
	problem := filter_engine_use(&w.engine, plan.filters[:], proc(data: rawptr, id: u64, f: Plan_Filter) {
		w := cast(^Blocking)data
		f := f
		f.path, f.name = strings.clone(f.path), strings.clone(f.name)
		recent_add(&w.gone, id, f)
	}, w)
	w.wants_programs = false
	for rule in policy.rules do if rule.is_on && policy.mode != .Watch && (rule.signer.kind != .None && rule.path == "" || rule.path != "" && !os.exists(rule.path)) do w.wants_programs = true
	filter_trace_hurry(&w.trace, policy.mode != .Watch)
	filter_talks("filters", policy.mode, len(w.engine.filters), "of", len(plan.filters), "names", len(names), "until", w.until, problem)
	if problem == "" && plan.missing > 0 do problem = "Programs looked up more names on your lists than Ice can block at once. The oldest get through."
	if problem == w.problem do return
	delete(w.problem)
	w.problem = strings.clone(problem)
	h.outlet.is_ready(h.outlet.data, h.can, w.problem)
}

// The programs that a rule about a signer could mean, with who signed them. In the temp allocator.
@(private = "file")
blocking_signed :: proc(w: ^Blocking, policy: ^Firewall_Policy) -> []Program {
	if policy.mode == .Watch do return nil
	paths := make(map[string]bool, context.temp_allocator)
	for rule in policy.rules {
		if !rule.is_on || rule.signer.kind == .None do continue
		if rule.path != "" { paths[rule.path] = true; continue }
		for _, path in w.processes.entries do if path.value != "" do paths[path.value] = true
	}
	programs := make([dynamic]Program, context.temp_allocator)
	for path in paths do append(&programs, Program{path = path, signer = blocking_signer(w, path)})
	return programs[:]
}

@(private = "file")
blocking_signer :: proc(w: ^Blocking, path: string) -> Signer {
	id, ok := file_id(path)
	if !ok do return {}
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, path)
	for n in ([?]i64{i64(id.size), i64(id.modified), i64(id.changed)}) { strings.write_byte(&b, '|'); strings.write_i64(&b, n) }
	key := strings.to_string(b)
	if known := recent_get(&w.signers, key); known != nil do return known^
	signer := wire_copy(signer_of_file(path))
	recent_add(&w.signers, strings.clone(key), signer)
	return signer
}

// ── Programs ──

@(private = "file")
blocking_note_process :: proc(w: ^Blocking, pid: i32, path: string) {
	if path == "" do return
	recent_remove(&w.processes, pid)
	recent_add(&w.processes, pid, strings.clone(path))
	// A rule can be about a program that wasn't there until now, or about whoever signed it.
	if w.wants_programs do w.is_stale = true
}

@(private = "file")
blocking_list_processes :: proc(w: ^Blocking) {
	snapshot := win.CreateToolhelp32Snapshot(win.TH32CS_SNAPPROCESS, 0)
	if snapshot == win.INVALID_HANDLE_VALUE do return
	defer win.CloseHandle(snapshot)
	entry := win.PROCESSENTRY32W{dwSize = size_of(win.PROCESSENTRY32W)}
	for ok := win.Process32FirstW(snapshot, &entry); ok; ok = win.Process32NextW(snapshot, &entry) {
		path, _ := process_run(i32(entry.th32ProcessID))
		blocking_note_process(w, i32(entry.th32ProcessID), path)
	}
}

@(private = "file")
blocking_path_of :: proc(w: ^Blocking, pid: i32) -> string {
	if path := recent_get(&w.processes, pid); path != nil do return path^
	path, _ := process_run(pid)
	return path
}

// "\Device\HarddiskVolume3\…" in the kernel's words, "C:\…" in everybody else's. "" for the system itself.
@(private = "file")
path_of_kernel :: proc(w: ^Blocking, path: string) -> string {
	if !strings.has_prefix(path, `\`) do return ""
	if known := recent_get(&w.paths, path); known != nil do return known^
	buffer: [1024]u16
	name := win.utf8_to_wstring(strings.concatenate({`\\?\GLOBALROOT`, path}, context.temp_allocator), context.temp_allocator)
	file := win.CreateFileW(cstring16(name), 0, win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE, nil, win.OPEN_EXISTING, 0, nil)
	if file == win.INVALID_HANDLE_VALUE do return ""
	defer win.CloseHandle(file)
	n := win.GetFinalPathNameByHandleW(file, cstring16(raw_data(buffer[:])), len(buffer), 0)
	if n == 0 || int(n) >= len(buffer) do return ""
	found, _ := win.wstring_to_utf8(cstring16(raw_data(buffer[:])), int(n), context.temp_allocator)
	found = strings.trim_prefix(found, `\\?\`)
	recent_add(&w.paths, strings.clone(path), strings.clone(found))
	return found
}

// The program behind a path. When several of them run, or none does any more, it is told without a number. The caller owns it.
@(private = "file")
blocking_program :: proc(w: ^Blocking, path: string) -> ^Program {
	at := host_clock()
	known := recent_get(&w.programs, path)
	if known != nil && at - known.at < PROGRAM_IS_FRESH do return program_clone(known.program)
	program: ^Program
	if path == "" {
		program = program_of(0, 0)
	} else {
		running, count := i32(0), 0
		for pid, p in w.processes.entries do if plan_is_path(p.value, path) {
			if now, _ := process_run(pid); plan_is_path(now, path) { running = pid; count += 1 }
		}
		program = count == 1 ? program_of(running, 0) : program_of_file(path)
		if program.signer.kind == .Unknown do program.signer = wire_copy(blocking_signer(w, path))
	}
	if known != nil { program_free(known.program); known^ = {program, at} }
	else do recent_add(&w.programs, strings.clone(path), Known{program, at})
	return program_clone(program)
}

// ── Names ──

@(private = "file")
blocking_learn :: proc(h: ^Filter_Host, w: ^Blocking, e: Looked_Up) {
	q, ok := lookup_event_read(e.bytes)
	if !ok do return
	path := blocking_path_of(w, e.pid)
	who := Program{path = path, pid = e.pid}
	app, now := lookup_app(&who), now_moment()
	filter_talks("looked up", e.pid, path, q.name, q.answers)
	lookups_note(&h.filter.lookups, &q, {}, 0, now, app)
	if path == "" do return
	policy := &h.filter.rules.firewall
	is_wanted := plan_wants_name(policy, w.lets[:], q.name)
	for a in q.answers {
		address := address_parse(a.value) or_continue
		if address_is_loopback(address) || address_is_none(address) do continue
		key := Name_Key{app, address}
		known := recent_get(&w.names, key)
		if known != nil && known.host == q.name {
			known.at = now
		} else {
			if known != nil && plan_wants_name(policy, w.lets[:], known.host) do w.is_stale = true
			recent_remove(&w.names, key)
			recent_add(&w.names, key, Plan_Name{strings.clone(path), strings.clone(q.name), address, now})
		}
	}
	for id in blocking_ids(w) {
		o := w.flows[id]
		if o.is_inbound || !plan_is_path(o.program.path, path) do continue
		if !lookup_names_open(o.host != "", o.is_likely, e.at, o.started, now) do continue
		// Only where this lookup led. What an earlier one says is asked when nothing newer can come any more.
		n := recent_get(&w.names, Name_Key{app, o.key.remote})
		if n != nil && n.at == now do blocking_give_name(h, w, id, o, now, false)
	}
	if !is_wanted || .Block not_in h.can do return
	// The filters first, so that nothing new gets through. What was quicker is open by now.
	w.is_stale = true
	blocking_use(h, w)
	for row in tcp_rows() {
		if address_is_loopback(row.remote) do continue
		n := recent_get(&w.names, Name_Key{app, row.remote})
		if n == nil || n.at != now || !plan_is_path(blocking_path_of(w, row.pid), path) do continue
		key := Conn_Key{local = row.local, remote = row.remote, local_port = row.local_port, remote_port = row.remote_port}
		if key in w.ids || recent_get(&w.told, key) != nil do continue
		program := program_of(row.pid, 0)
		defer program_free(program)
		if d := blocking_decide(h, program, n.host, key, false); d.is_drop {
			blocking_cut(w, key)
			blocking_say(h, w, key, program, d.rule_name)
		}
	}
}

@(private = "file")
blocking_give_name :: proc(h: ^Filter_Host, w: ^Blocking, id: u64, o: ^Open, now: Moment, is_likely: bool) {
	app := lookup_app(o.program)
	n := recent_get(&w.names, Name_Key{app, o.key.remote})
	if n == nil do return
	is_corrected := o.host != "" && o.host != n.host
	o.is_likely = is_likely
	delete(o.host)
	o.host = strings.clone(n.host)
	named := Flow_Named{id = id, host = strings.clone(n.host), is_corrected = is_corrected}
	if known := lookups_find(&h.filter.lookups, o.key.remote, app, now); known != nil do named.lookup, named.cnames = known.lookup, texts_clone(known.aliases)
	host_tell(h, named)
	blocking_check(h, w, id)
}

@(private = "file")
blocking_name :: proc(w: ^Blocking, p: ^Program, remote: Address) -> string {
	n := recent_get(&w.names, Name_Key{lookup_app(p), remote})
	return n != nil ? n.host : ""
}

// ── Connections ──

@(private = "file")
blocking_ids :: proc(w: ^Blocking) -> []u64 {
	ids := make([dynamic]u64, 0, len(w.flows), context.temp_allocator)
	for id in w.flows do append(&ids, id)
	return ids[:]
}

@(private = "file")
blocking_decide :: proc(h: ^Filter_Host, p: ^Program, host: string, key: Conn_Key, is_inbound: bool) -> Decision {
	f, now := h.filter, now_moment()
	if f.rules.firewall.mode == .Watch do return {}
	// The window's own connections are those of others that it reads along with, and each was asked about there.
	if !is_inbound && (cast(^Blocking)h.state).relays != "" && plan_is_path(p.path, (cast(^Blocking)h.state).relays) do return {}
	if f.readers.needs_signer(&f.rules.firewall, p, now) do f.readers.identify(p, true)
	d, _ := f.readers.decide(&f.rules.firewall, {program = p, host = host, remote = key.remote, port = key.remote_port, transport = key.transport, is_inbound = is_inbound}, now)
	return d
}

// Takes over the event.
@(private = "file")
blocking_event :: proc(h: ^Filter_Host, w: ^Blocking, event: Event) {
	#partial switch e in event {
	case ^Flow:
		key := Conn_Key{local = e.local, remote = e.remote, local_port = e.local_port, remote_port = e.remote_port, transport = e.transport}
		// It was cut before the monitor saw it, and hasn't quite gone.
		if recent_get(&w.told, key) != nil && key not_in w.ids { event_free(event); return }
		o := new(Open)
		o^ = {key = key, program = program_clone(e.program), started = e.started, is_inbound = e.is_inbound}
		if !e.is_inbound && e.host == "" && !w.trace.is_quick {
			// The lookup that led here may not have been told yet, and an older one could have been for another site.
			append(&w.unsure, Unsure{e.id, host_clock() + NAME_IS_CALM})
		} else if !e.is_inbound {
			name := blocking_name(w, e.program, e.remote)
			o.host, o.is_likely = strings.clone(e.host != "" ? e.host : name), e.host == ""
			known := lookups_find(&h.filter.lookups, e.remote, lookup_app(e.program), now_moment())
			if e.host == "" && known != nil {
				delete(e.host)
				texts_free(e.cnames)
				e.host, e.lookup, e.cnames = strings.clone(known.host), known.lookup, texts_clone(known.aliases)
			}
		}
		id := e.id
		if old, is_known := w.ids[key]; is_known do blocking_forget(w, old)
		w.flows[id], w.ids[key] = o, id
		host_tell(h, e)
		blocking_check(h, w, id)
		return
	case Flow_Named:
		if o := w.flows[e.id]; o != nil && o.host == "" && e.host != "" do o.host = strings.clone(e.host)
		if e.id in w.flows { host_tell(h, e); blocking_check(h, w, e.id); return }
	case Flow_Closed:
		if e.id in w.flows { blocking_forget(w, e.id); host_tell(h, e); return }
	case:
		if event_flow(event) in w.flows { host_tell(h, event); return }
	}
	// About one that was blocked. That is the last there is to say about it.
	event_free(event)
}

@(private = "file")
blocking_forget :: proc(w: ^Blocking, id: u64) {
	_, o := delete_key(&w.flows, id)
	if o == nil do return
	delete_key(&w.ids, o.key)
	open_free(o)
}

// Whether an open one may stay open, with the rules and the name as they are now.
@(private = "file")
blocking_check :: proc(h: ^Filter_Host, w: ^Blocking, id: u64) {
	o := w.flows[id]
	if o == nil do return
	d := blocking_decide(h, o.program, o.host, o.key, o.is_inbound)
	if d.is_drop do blocking_end(h, w, id, d.rule_name)
}

@(private = "file")
blocking_end :: proc(h: ^Filter_Host, w: ^Blocking, id: u64, by: string) {
	o := w.flows[id]
	blocking_cut(w, o.key)
	recent_remove(&w.told, o.key)
	recent_add(&w.told, o.key, host_clock())
	sync.atomic_add(&h.filter.blocked, 1)
	host_tell(h, Flow_Blocked{id = id, at = now_moment(), by = strings.clone(by != "" ? by : "Blocked")})
	blocking_forget(w, id)
}

// Ends a connection for both sides. Where Windows doesn't do that, a filter for this very connection lets nothing of it
// through any more, and it ends by itself.
@(private = "file")
blocking_cut :: proc(w: ^Blocking, key: Conn_Key) {
	if key.transport != .TCP do return
	for row in tcp_rows() do if row.local == key.local && row.remote == key.remote && row.local_port == key.local_port && row.remote_port == key.remote_port {
		is_cut := tcp_cut(row)
		filter_talks("cut", address_text(row.remote), row.remote_port, is_cut)
		if is_cut do return
	}
	for is_inbound in ([?]bool{false, true}) {
		f := Plan_Filter{is_block = true, is_inbound = is_inbound, is_v6 = key.remote.is_v6, network = {key.remote, key.remote.is_v6 ? 128 : 32}, port = key.remote_port, local_port = key.local_port, transports = {.TCP}, kind = .Rule}
		append(&w.cuts, Cut{f, host_clock() + CUT_HOLDS})
	}
	w.is_stale = true
}

// ── What was refused ──

@(private = "file")
blocking_refusal :: proc(h: ^Filter_Host, w: ^Blocking, r: Engine_Refusal, at: f64, is_late: bool) {
	filter: ^Plan_Filter
	for f, id in w.engine.filters do if id == r.filter { f := f; filter = &f; break }
	if filter == nil do filter = recent_get(&w.gone, r.filter)
	// Somebody else's filter, or one of those that only end a connection. That one was told of already.
	if filter == nil || !filter.is_block || filter.local_port != 0 do return
	key := Conn_Key{local = r.local, remote = r.remote, local_port = r.local_port, remote_port = r.remote_port, transport = r.transport}
	if last := recent_get(&w.told, key); last != nil && at - last^ < SAME_REFUSAL do return
	path := path_of_kernel(w, r.path)
	who := Program{path = path}
	name := lookups_find(&h.filter.lookups, r.remote, lookup_app(&who), now_moment())
	// Also when there is one: sites share addresses, and that one may be from an earlier lookup.
	if !is_late && !filter.is_inbound {
		if len(w.late) >= HEARD_MAX do return
		later := r
		later.path = strings.clone(r.path)
		append(&w.late, Late{later, at + NAME_IS_LATE})
		return
	}
	filter_talks("refused", path, address_text(r.remote), r.remote_port, filter.kind, filter.name, name != nil ? name.host : "")
	if filter.kind == .Ask { blocking_ask(h, w, key, path, name != nil ? name.host : ""); return }
	if id, is_open := w.ids[key]; is_open { blocking_end(h, w, id, filter.name); return }
	program := blocking_program(w, path)
	defer program_free(program)
	blocking_say(h, w, key, program, filter.name, filter.is_inbound)
}

// Tells of a connection that never opened, or only for a moment.
@(private = "file")
blocking_say :: proc(h: ^Filter_Host, w: ^Blocking, key: Conn_Key, program: ^Program, by: string, is_inbound := false) {
	recent_remove(&w.told, key)
	recent_add(&w.told, key, host_clock())
	sync.atomic_add(&h.filter.blocked, 1)
	f, now := new(Flow), now_moment()
	f.id, f.started, f.last_moved, f.ended = flow_id_new(), now, now, now
	f.program, f.state, f.blocked_by = program_clone(program), .Blocked, strings.clone(by != "" ? by : "Blocked")
	f.local, f.remote, f.local_port, f.remote_port, f.transport, f.is_inbound = key.local, key.remote, key.local_port, key.remote_port, key.transport, is_inbound
	f.owner = owner_of(f.remote)
	if name := lookups_find(&h.filter.lookups, key.remote, lookup_app(program), now); name != nil && !is_inbound {
		f.host, f.lookup, f.cnames = strings.clone(name.host), name.lookup, texts_clone(name.aliases)
	}
	host_tell(h, f)
}

// ── Asking ──

// The try is over already, so the question is about the next one. While the reader thinks, further tries fail as well.
@(private = "file")
blocking_ask :: proc(h: ^Filter_Host, w: ^Blocking, key: Conn_Key, path, host: string) {
	is_same :: proc(path, host: string, address: Address, port: u16, path2, host2: string, address2: Address, port2: u16) -> bool {
		return port == port2 && plan_is_path(path, path2) && (host != "" ? host == host2 : address == address2)
	}
	for q in w.asked do if is_same(q.path, q.host, q.address, q.port, path, host, key.remote, key.remote_port) do return
	// The answer came while this was on its way.
	for l in w.lets do if is_same(l.path, l.host, l.address, l.port, path, host, key.remote, key.remote_port) do return
	id := flow_id_new()
	append(&w.asked, Question{id, strings.clone(path), strings.clone(host), key.remote, key.remote_port})
	program := blocking_program(w, path)
	defer program_free(program)
	verdict, _ := filter_open(h.filter, {id = id, program = program, host = host, local = key.local, remote = key.remote, local_port = key.local_port, remote_port = key.remote_port, transport = .TCP, is_refused = true}, host_clock(), now_moment())
	if verdict != .Pause do blocking_resume(h, id, verdict, false)
}

@(private = "file")
blocking_resume :: proc(h: ^Filter_Host, id: u64, verdict: Open_Verdict, is_read: bool) {
	w := cast(^Blocking)h.state
	for q, i in w.asked do if q.id == id {
		unordered_remove(&w.asked, i)
		if verdict == .Drop { delete(q.path); delete(q.host); return }
		append(&w.lets, Plan_Let{q.path, q.host, q.address, q.port, now_moment() + ANSWER_HOLDS})
		w.is_stale = true
		blocking_use(h, w)
		return
	}
}

// ── Ending a connection ──

foreign import cut_iphlpapi "system:iphlpapi.lib"
@(default_calling_convention = "system", private = "file")
foreign cut_iphlpapi { SetTcpEntry :: proc(row: rawptr) -> u32 --- }

@(private = "file")
END :: 12 // the only state that anybody can ask for

// Windows has a way to do this for IPv4. For IPv6 it has only the one that its own does it with, in nsi.dll, which isn't
// documented. So that is looked for when it is needed, and only its yes counts.
tcp_cut :: proc(r: Tcp_Row) -> bool {
	if !r.remote.is_v6 {
		number :: proc(a: Address) -> u32 { return transmute(u32)[4]u8{a.bytes[0], a.bytes[1], a.bytes[2], a.bytes[3]} }
		row := [5]u32{END, number(r.local), u32(transmute(u16)u16be(r.local_port)), number(r.remote), u32(transmute(u16)u16be(r.remote_port))}
		return SetTcpEntry(&row) == 0
	}
	Module :: struct { length: u16, type: i32, id: win.GUID }
	Place :: struct { family: u16, port: u16be, flow: u32, address: [16]u8, scope: u32 }
	#assert(size_of(Module) == 24 && size_of(Place) == 28)
	Set :: #type proc "system" (store, action: u32, module: ^Module, kind: u32, key: rawptr, key_size: u32, value: rawptr, value_size: u32) -> u32
	nsi := win.LoadLibraryExW(win.L("nsi.dll"), nil, {.LOAD_LIBRARY_SEARCH_SYSTEM32})
	if nsi == nil do return false
	defer win.FreeLibrary(nsi)
	set := cast(Set)win.GetProcAddress(nsi, "NsiSetAllParameters")
	if set == nil do return false
	ACTIVE, CHANGE, ENDS :: 1, 2, 16
	tcp := Module{24, 1, {0xeb004a03, 0x9b1a, 0x11d4, {0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc}}}
	ends := [2]Place{{23, u16be(r.local_port), 0, r.local.bytes, r.local_scope}, {23, u16be(r.remote_port), 0, r.remote.bytes, r.remote_scope}}
	state := u32(END)
	return set(ACTIVE, CHANGE, &tcp, ENDS, &ends, size_of(ends), &state, size_of(state)) == 0
}
