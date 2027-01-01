package ice

import "base:runtime"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

// The service: what `ice service` runs until the system stops it. It holds the filter, the journal, whoever reads along and
// the capture, and talks to the window.
//
// Threads: the filter has its own (filter_host.odin), each window's cable has two, one waits for windows, and the service's
// own thread does everything else, in order, from its inbox. That one may read a program's file or write to the disk, so
// nothing that is in a hurry goes through it: questions go straight to the window, and answers straight to the filter.
//
// Several windows can be there. The one that came last gets the events, and when it leaves, the one before it does again.

SERVER_EVENTS_MAX :: 200_000 // that wait for the service's own thread. What was said on connections goes first
SERVER_EVENTS_HEAVY :: 64 * 1024 * 1024
WINDOWS_MAX :: 16
JOURNAL_MAX :: 16 * 1024 * 1024
PACKETS_UNDERWAY :: 8 // batches the window hasn't confirmed. What comes then is lost, and counted
STATUS_WATCHED :: 1.0
STATUS_ALONE :: 10.0

Server_Options :: struct {
	owner:  string, // who may talk to it: a user's number, or a SID on Windows
	folder: string, // for its settings and its journal. Only it may read them
	path:   string, // of the cable
	system: System_Filter,
	readers: Filter_Readers,
	pace:   Delivery_Pace,
}

@(private = "file")
Window :: struct { cable: ^Cable, is_watched: bool }

@(private = "file")
Asked :: struct { cable: ^Cable, request: Request }
@(private = "file")
Left :: struct { cable: ^Cable }
@(private = "file")
Filter_Is_Ready :: struct { can: Abilities, problem: string }
@(private = "file")
Server_Mail :: union { Asked, Left, Filter_Is_Ready, Packet_Batch, Capture_Status }

Server :: struct {
	allocator: runtime.Allocator, // of everything here, whichever thread makes or frees it
	options:   Server_Options, // its texts are owned
	started:   Moment,
	listener:  Cable_Listener,
	accepts:   ^thread.Thread,
	thread:    ^thread.Thread,
	wakes:     sync.Sema,

	mutex:     sync.Mutex, // for these
	mail:      [dynamic]Server_Mail,
	events:    [dynamic]Event,
	weight:    int,
	lost:      int, // events, since the start
	cables:    [dynamic]^Cable, // everybody who is connected, whether they said hello or not
	is_over:   bool,

	in_front:  sync.Mutex, // for this one. Another lock, because writing a large message down takes a moment
	window:    ^Cable, // who gets events and questions

	knock:     bool, // atomic: the service's own thread sleeps until something comes
	underway:  int, // atomic: packet batches

	// The rest belongs to the service's own thread.
	windows:   [dynamic]Window,
	delivery:  ^Delivery,
	journal:   ^Journal,
	host:      ^Filter_Host,
	relay:     ^Relay,
	let_go:    sync.Sema, // the filter hands nothing to the relay any more
	capture:   ^Capture,
	can:       Abilities,
	firewall:  Firewall_Policy,
	reading:   Reading_Policy,
	authority: Authority,
	is_leaving: bool,
	problem:   [Server_Problem]string, // owned
	status:    Service_Status, // as it was sent last
	status_at: f64,
	read:      int, // atomic
	packets:   u64, // the number of the last batch
	packets_lost: u64,
}

@(private = "file")
Server_Problem :: enum { Filter, Reading, Settings, Journal }

server_start :: proc(options: Server_Options) -> (s: ^Server, problem: string) {
	if !service_folder_make(options.folder) do return nil, "Ice’s service couldn’t make its folder."
	listener, no_listener := cable_listen(options.path, options.owner)
	if no_listener != "" do return nil, no_listener
	s = new(Server)
	s.allocator, s.options, s.listener, s.started = context.allocator, options, listener, now_moment()
	s.options.owner, s.options.folder, s.options.path = strings.clone(options.owner), strings.clone(options.folder), strings.clone(options.path)
	if s.options.pace == {} do s.options.pace = DELIVERY_PACE
	s.thread = thread.create_and_start_with_poly_data(s, server_run)
	s.accepts = thread.create_and_start_with_poly_data(s, server_accept)
	return s, ""
}

// Writes down what is still in memory. Traffic goes on without it.
server_stop :: proc(s: ^Server) {
	cable_listener_end(&s.listener)
	thread.join(s.accepts)
	thread.destroy(s.accepts)
	{
		sync.guard(&s.mutex)
		s.is_over = true
	}
	sync.sema_post(&s.wakes)
	thread.join(s.thread)
	thread.destroy(s.thread)
	cable_listener_free(&s.listener)
	delete(s.options.owner); delete(s.options.folder); delete(s.options.path)
	free(s)
}

// ── From other threads ──

@(private = "file")
server_accept :: proc(s: ^Server) {
	context.allocator = s.allocator
	for {
		free_all(context.temp_allocator)
		socket := cable_accept(&s.listener, s.options.owner) or_break
		sync.guard(&s.mutex)
		if len(s.cables) >= WINDOWS_MAX { cable_socket_free(&socket); continue }
		append(&s.cables, cable_open(socket, {s, server_takes, server_ends}))
	}
}

@(private = "file")
server_takes :: proc(data: rawptr, cable: ^Cable, bytes: []u8) -> bool {
	s := cast(^Server)data
	request, ok := wire_take(Request, bytes)
	if !ok do return false
	if answer, is_answer := request.(Give_Answer); is_answer {
		// The host lives longer than every cable.
		if s.host != nil do host_send(s.host, answer)
		return true
	}
	server_post(s, Asked{cable, request})
	return true
}

@(private = "file")
server_ends :: proc(data: rawptr, cable: ^Cable) { server_post(cast(^Server)data, Left{cable}) }

@(private = "file")
server_post :: proc(s: ^Server, mail: Server_Mail) {
	{
		sync.guard(&s.mutex)
		append(&s.mail, mail)
	}
	sync.sema_post(&s.wakes)
}

// Every event of the filter and of the relay comes through here, from their threads. It owns the event from here on.
@(private = "file")
server_tells :: proc(data: rawptr, event: Event) {
	s := cast(^Server)data
	context.allocator = s.allocator
	is_full: bool
	{
		sync.guard(&s.mutex)
		weight := event_weight(event)
		if s.weight + weight > SERVER_EVENTS_HEAVY && weight > 0 || len(s.events) >= SERVER_EVENTS_MAX {
			s.lost += 1
			event_free(event)
			return
		}
		append(&s.events, event)
		s.weight += weight
		is_full = len(s.events) % DELIVERY_PACE.full == 0
	}
	// While something is due already, it takes along what comes until then.
	if is_full || sync.atomic_exchange(&s.knock, false) do sync.sema_post(&s.wakes)
}

// To the window that is in front, at once. False when there is none, or it doesn't keep up.
@(private = "file")
server_say :: proc(s: ^Server, reply: Reply) -> bool {
	sync.guard(&s.in_front)
	return s.window != nil && cable_send(s.window, reply)
}

@(private = "file")
server_outlet :: proc(s: ^Server) -> Host_Outlet {
	return {
		data = s,
		tells = server_tells,
		asks = proc(data: rawptr, ask: Ask) {
			ask := ask
			server_say(cast(^Server)data, ask)
			wire_free(&ask)
		},
		ask_ends = proc(data: rawptr, id: u64) { server_say(cast(^Server)data, Ask_Is_Over{id}) },
		is_ready = proc(data: rawptr, can: Abilities, problem: string) { server_post(cast(^Server)data, Filter_Is_Ready{can, strings.clone(problem)}) },
	}
}

// ── The service’s own thread ──

@(private = "file")
server_run :: proc(s: ^Server) {
	context.allocator = s.allocator
	server_load(s)
	server_open_journal(s)
	store := Delivery_Store {
		data    = s,
		adds    = proc(data: rawptr, events: []Event) { journal_add((cast(^Server)data).journal, events) },
		next    = proc(data: rawptr, events_max: int) -> (batch: Batch, ok: bool) { return journal_next((cast(^Server)data).journal, events_max) },
		done    = proc(data: rawptr, number: u64) { journal_done((cast(^Server)data).journal, number) },
		forgets = proc(data: rawptr) { journal_forget((cast(^Server)data).journal) },
	}
	s.delivery = delivery_make(store, {
		data      = s,
		// What can't be sent isn't lost: the window doesn't confirm it, and gets it again.
		sends     = proc(data: rawptr, batch: Batch) { server_say(cast(^Server)data, batch) },
		// It remembers what it found out, so only the first connection of a program takes long.
		completes = proc(data: rawptr, program: ^Program) { program_identify(program) },
	}, s.options.pace)
	host := host_start(s.options.system, s.options.readers, server_outlet(s))
	sync.atomic_store(&s.host, host)
	// The rules hold from the first connection on, long before anybody opens a window.
	host_send(host, Set_Reading{wire_copy(s.reading)})
	host_send(host, Set_Firewall{wire_copy(s.firewall)})

	for {
		free_all(context.temp_allocator)
		mail: [dynamic]Server_Mail
		is_over: bool
		{
			sync.guard(&s.mutex)
			mail, s.mail = s.mail, {}
			is_over = s.is_over
		}
		for &m in mail do server_open_mail(s, &m)
		delete(mail)
		if is_over do break
		at := host_clock()
		server_take_events(s, at)
		due := delivery_turn(s.delivery, at)
		status_due := server_tell_status(s, at)
		if status_due > 0 && (due == 0 || status_due < due) do due = status_due
		if due > 0 && s.delivery.due > 0 {
			sync.sema_wait_with_timeout(&s.wakes, duration_of(due - at))
			continue
		}
		// Nothing is due for events, so the next one has to say that it is there. It may have come just now.
		sync.atomic_store(&s.knock, true)
		has_events: bool
		{
			sync.guard(&s.mutex)
			has_events = len(s.events) > 0
		}
		if has_events do continue
		if due > 0 do sync.sema_wait_with_timeout(&s.wakes, duration_of(due - at))
		else do sync.sema_wait(&s.wakes)
	}
	server_end(s)
}

@(private = "file")
server_take_events :: proc(s: ^Server, at: f64) {
	events: [dynamic]Event
	{
		sync.guard(&s.mutex)
		events, s.events, s.weight = s.events, {}, 0
	}
	for event in events do delivery_add(s.delivery, event, at)
	delete(events)
}

@(private = "file")
server_end :: proc(s: ^Server) {
	if s.capture != nil do capture_stop(s.capture)
	// No answer may reach the filter once it is gone, so the windows go first.
	cables: []^Cable
	{
		sync.guard(&s.in_front)
		s.window = nil
	}
	{
		sync.guard(&s.mutex)
		cables = slice.clone(s.cables[:], context.temp_allocator)
	}
	for c in cables do cable_free(c)
	server_close_relay(s)
	host_stop(s.host)
	server_take_events(s, host_clock())
	delivery_close(s.delivery)
	journal_close(s.journal)
	for &m in s.mail do server_mail_free(&m)
	delete(s.mail)
	delete(s.events)
	delete(s.cables)
	delete(s.windows)
	wire_free(&s.firewall); wire_free(&s.reading); wire_free(&s.authority); wire_free(&s.status)
	for p in s.problem do delete(p)
}

@(private = "file")
server_mail_free :: proc(m: ^Server_Mail) {
	switch &e in m {
	case Asked: wire_free(&e.request)
	case Left:
	case Filter_Is_Ready: delete(e.problem)
	case Packet_Batch: wire_free(&e)
	case Capture_Status: wire_free(&e)
	}
}

@(private = "file")
server_open_mail :: proc(s: ^Server, m: ^Server_Mail) {
	defer server_mail_free(m)
	switch &e in m {
	case Asked: server_asked(s, e.cable, &e.request)
	case Left:
		for w, i in s.windows do if w.cable == e.cable { ordered_remove(&s.windows, i); break }
		{
			sync.guard(&s.mutex)
			for c, i in s.cables do if c == e.cable { unordered_remove(&s.cables, i); break }
		}
		was_in_front: bool
		{
			sync.guard(&s.in_front)
			was_in_front = s.window == e.cable
			if was_in_front do s.window = nil
		}
		cable_free(e.cable)
		if was_in_front {
			// Whoever comes next doesn't know what this one was asked.
			host_send(s.host, Somebody_Is_There{false})
			server_choose_window(s)
		}
	case Filter_Is_Ready:
		if e.can != s.can {
			s.can = e.can
			for w in s.windows do cable_send(w.cable, Reply(server_welcome(s)))
			server_use_relay(s)
		}
		server_set_problem(s, .Filter, e.problem)
	case Packet_Batch:
		if sync.atomic_load(&s.underway) >= PACKETS_UNDERWAY {
			s.packets_lost += u64(len(e.packets))
			break
		}
		s.packets += 1
		e.number = s.packets
		if server_say(s, e) do sync.atomic_add(&s.underway, 1)
	case Capture_Status:
		e.lost += s.packets_lost
		server_say(s, e)
	}
}

@(private = "file")
server_welcome :: proc(s: ^Server) -> Welcome { return {SERVICE_VERSION, s.can, s.started} }

// The one that came last gets what happens.
@(private = "file")
server_choose_window :: proc(s: ^Server) {
	now_in_front: ^Cable = len(s.windows) > 0 ? s.windows[len(s.windows) - 1].cable : nil
	// What the one before has and didn't confirm is given up first, so that nothing goes to the wrong one.
	delivery_disconnect(s.delivery)
	{
		sync.guard(&s.in_front)
		s.window = now_in_front
	}
	sync.atomic_store(&s.underway, 0)
	if now_in_front == nil {
		// Nobody is left to answer a question, or to look at packets.
		host_send(s.host, Somebody_Is_There{false})
		host_send(s.host, Set_Watched{false})
		server_stop_capture(s)
		return
	}
	w := s.windows[len(s.windows) - 1]
	at := host_clock()
	delivery_watched(s.delivery, w.is_watched, at)
	delivery_connect(s.delivery)
	host_send(s.host, Somebody_Is_There{true})
	host_send(s.host, Set_Watched{w.is_watched})
	s.status_at = 0
}

@(private = "file")
server_asked :: proc(s: ^Server, cable: ^Cable, request: ^Request) {
	window: ^Window
	for &w in s.windows do if w.cable == cable do window = &w
	if hello, is_hello := request.(Say_Hello); is_hello {
		// Whoever is another version learns which one this is, and nothing else.
		cable_send(cable, Reply(server_welcome(s)))
		if window != nil || hello.version != SERVICE_VERSION do return
		append(&s.windows, Window{cable, true})
		server_choose_window(s)
		return
	}
	if window == nil do return
	is_in_front := window == &s.windows[len(s.windows) - 1]
	switch &e in request {
	case Say_Hello, Give_Answer:
	case Set_Watched:
		window.is_watched = e.is_watched
		if !is_in_front do return
		delivery_watched(s.delivery, e.is_watched, host_clock())
		host_send(s.host, e)
	case Set_Firewall:
		wire_free(&s.firewall)
		s.firewall, e = e.policy, {}
		server_save(s, .Firewall)
		host_send(s.host, Set_Firewall{wire_copy(s.firewall)})
		s.status_at = 0
	case Set_Reading:
		wire_free(&s.reading)
		s.reading, e = e.policy, {}
		server_save(s, .Reading)
		host_send(s.host, Set_Reading{wire_copy(s.reading)})
		server_use_relay(s)
		s.status_at = 0
	case Set_Authority:
		is_same := string(e.certificate) == string(s.authority.certificate) && string(e.key) == string(s.authority.key)
		if is_same do return
		wire_free(&s.authority)
		s.authority, e = {e.certificate, e.key}, {}
		server_save(s, .Authority)
		server_close_relay(s)
		server_use_relay(s)
		s.status_at = 0
	case Start_Capture:
		if !is_in_front do return
		server_stop_capture(s)
		s.packets_lost = 0
		sync.atomic_store(&s.underway, 0)
		problem: string
		s.capture, problem = capture_start(e.config, {
			data  = s,
			gives = proc(data: rawptr, packets: []Captured) {
				context.allocator = (cast(^Server)data).allocator
				server_post(cast(^Server)data, wire_copy(Packet_Batch{0, packets}))
			},
			tells = proc(data: rawptr, status: Capture_Status) {
				context.allocator = (cast(^Server)data).allocator
				server_post(cast(^Server)data, wire_copy(status))
			},
		})
		if s.capture == nil do server_say(s, Capture_Status{network = e.config.network, problem = problem})
	case Stop_Capture: server_stop_capture(s)
	case Got_Batch: if is_in_front do delivery_got(s.delivery, e.number)
	case Got_Packets: if is_in_front && sync.atomic_load(&s.underway) > 0 do sync.atomic_sub(&s.underway, 1)
	case Forget_Everything:
		s.is_leaving = true
		delivery_forget(s.delivery)
		for what in Kept do os.remove(kept_path(s, what))
		cable_send(cable, Reply(Done_Forgetting{}))
	}
}

@(private = "file")
server_stop_capture :: proc(s: ^Server) {
	if s.capture == nil do return
	capture_stop(s.capture)
	s.capture = nil
	server_say(s, Capture_Status{})
}

// ── Reading along ──

// Only there while the reader has chosen something, and has made the certificate for it.
@(private = "file")
server_use_relay :: proc(s: ^Server) {
	is_wanted := .Read in s.can && len(s.authority.key) > 0 && reading_has_targets(s.reading)
	if !is_wanted { server_close_relay(s); server_set_problem(s, .Reading, ""); return }
	if s.relay != nil do return
	problem: string
	s.relay, problem = relay_open(s.authority)
	server_set_problem(s, .Reading, problem)
	if s.relay != nil do host_send(s.host, Use_Relay{s.relay, nil})
}

@(private = "file")
server_close_relay :: proc(s: ^Server) {
	if s.relay == nil do return
	host_send(s.host, Use_Relay{nil, &s.let_go})
	sync.sema_wait(&s.let_go)
	relay_close(s.relay)
	s.relay = nil
}

// ── What it keeps ──

@(private = "file")
Kept :: enum { Firewall, Reading, Authority }

@(private = "file")
kept_path :: proc(s: ^Server, what: Kept) -> string {
	NAMES := [Kept]string{.Firewall = "firewall", .Reading = "reading", .Authority = "authority"}
	return strings.concatenate({s.options.folder, "/", NAMES[what]}, context.temp_allocator)
}

// Settings that come after all mean that Ice stays.
@(private = "file")
server_save :: proc(s: ^Server, what: Kept) {
	if s.is_leaving {
		s.is_leaving = false
		delivery_keep_again(s.delivery)
	}
	bytes := make([dynamic]u8, context.temp_allocator)
	switch what {
	case .Firewall: wire_put(&bytes, s.firewall)
	case .Reading: wire_put(&bytes, s.reading)
	case .Authority: wire_put(&bytes, s.authority)
	}
	is_kept := what == .Authority && len(s.authority.key) == 0 ? os.remove(kept_path(s, what)) == nil || !os.exists(kept_path(s, what)) : file_replace(kept_path(s, what), bytes[:])
	server_set_problem(s, .Settings, is_kept ? "" : "Ice’s service couldn’t save what you chose. It holds until the computer restarts.")
}

@(private = "file")
server_load :: proc(s: ^Server) {
	s.firewall = wire_copy(FIREWALL_DEFAULT)
	for what in Kept {
		path := kept_path(s, what)
		bytes, err := os.read_entire_file(path, context.temp_allocator)
		if err != nil do continue
		ok: bool
		switch what {
		case .Firewall:
			fresh: Firewall_Policy
			if fresh, ok = wire_take(Firewall_Policy, bytes); ok { wire_free(&s.firewall); s.firewall = fresh }
		case .Reading: s.reading, ok = wire_take(Reading_Policy, bytes)
		case .Authority: s.authority, ok = wire_take(Authority, bytes)
		}
		if !ok do server_set_problem(s, .Settings, "What you chose couldn’t be read. Open Ice to send it again.")
	}
}

@(private = "file")
server_open_journal :: proc(s: ^Server) {
	problem: string
	s.journal, problem = journal_open(strings.concatenate({s.options.folder, "/"}, context.temp_allocator), JOURNAL_MAX)
	server_set_problem(s, .Journal, problem)
}

// ── How it is doing ──

@(private = "file")
server_set_problem :: proc(s: ^Server, which: Server_Problem, text: string) {
	if s.problem[which] == text do return
	delete(s.problem[which])
	s.problem[which] = strings.clone(text)
	s.status_at = 0
}

// The numbers change all the time, so they wait a second, or ten while nobody looks. Something the reader did shows at
// once. The result is when the next one is due, 0: nothing has changed.
@(private = "file")
server_tell_status :: proc(s: ^Server, at: f64) -> f64 {
	if len(s.windows) == 0 do return 0
	status := Service_Status {
		is_filtering  = s.can != {},
		is_reading    = s.relay != nil,
		has_authority = len(s.authority.key) > 0,
		mode          = s.firewall.mode,
		open          = sync.atomic_load(&s.host.filter.open),
		blocked       = sync.atomic_load(&s.host.filter.blocked),
		read          = sync.atomic_load(&s.read),
		waiting       = journal_count(s.journal),
	}
	for p in s.problem do if p != "" { status.problem = p; break }
	last := s.status
	last.memory = 0
	if s.status_at > 0 && status == last do return 0
	next := s.status_at + (s.windows[len(s.windows) - 1].is_watched ? STATUS_WATCHED : STATUS_ALONE)
	if s.status_at > 0 && at < next do return next
	status.memory = memory_in_use()
	wire_free(&s.status)
	s.status, s.status_at = wire_copy(status), at
	server_say(s, status)
	return 0
}

@(private = "file")
duration_of :: proc(seconds: f64) -> time.Duration { return time.Duration(max(0, seconds) * 1e9) }
