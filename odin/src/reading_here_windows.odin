package ice

import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import win "core:sys/windows"
import "core:time"
import sdl "vendor:sdl3"

// Reading along on Windows. Windows lets nobody but a driver take over a connection, so Ice does it as a proxy that programs
// go to because Windows tells them to (proxy.odin, system_proxy_windows.odin). That setting belongs to the user, and so does
// the list of certificates that they trust. So the window does this, and not the service: reading ends with the window.
//
// Only programs that follow Windows' proxy setting come this way. Browsers do, and most programs with a window.
//
// A program that goes through Ice is no longer the one that goes outside, Ice is. So the rules are asked here for it, and
// the service lets the window's own connections pass meanwhile.
//
// When Ice crashes while it reads, a second, tiny Ice that waited for that puts the setting back.

READS_HERE :: true

@(private = "file")
OWN_PORTS_MAX :: 4_096

@(private = "file")
Waiting :: struct { flow: u64, comes: sync.Sema, is_answered, allows: bool }

@(private = "file")
here: struct {
	folder:    string, // owned, "" while nothing has begun
	relay:     ^Relay,
	proxy:     ^Proxy,
	guard:     win.HANDLE,
	tried:     Reading_Policy, // what was asked for last, whatever came of it. Owned
	has_tried: bool,
	wake_kind: u32,

	mutex:     sync.Mutex, // for the rest
	events:    [dynamic]Event,
	asks:      [dynamic]Ask,
	over:      [dynamic]u64, // questions
	waiting:   [dynamic]^Waiting,
	rules:     Firewall_Policy, // owned
	enforces:  bool, // the service holds everybody to the rules, so this does as well
	answered:  Recent(string, f64),
	own_ports: Recent(u16, bool), // of the connections that Ice opened for others
}

reading_here_is_on :: proc() -> bool { return here.proxy != nil }

// First thing at each start: puts back what a crash left behind.
reading_here_begin :: proc(folder: string, wake_kind: u32) {
	here.folder, here.wake_kind = strings.clone(strings.trim_right(folder, `\/`)), wake_kind
	here.answered.limit = ANSWERS_WAITING_MAX
	here.answered.drops = proc(key: string, _: f64) { delete(key) }
	here.own_ports.limit = OWN_PORTS_MAX
	system_proxy_restore(here.folder)
}

// Makes it what the reader wants now. Call it when that, the rules, the certificate or the service have changed.
reading_here_use :: proc(e: ^Explorer) {
	c := e.control
	if c.is_demo || here.folder == "" do return
	{
		rules := wire_copy(c.prefs.firewall)
		sync.guard(&here.mutex)
		wire_free(&here.rules)
		here.rules, here.enforces = rules, c.has_welcome && .Block in c.can
		if !here.enforces || here.rules.mode != .Ask do for w in here.waiting do sync.sema_post(&w.comes)
	}
	is_wanted := c.is_trusted && reading_has_targets(c.prefs.reading)
	if !is_wanted {
		if here.has_tried do text_set(&c.reading_problem, "")
		reading_here_stop()
		return
	}
	if here.has_tried && wire_equal(here.tried, c.prefs.reading) do return
	wire_free(&here.tried)
	here.tried, here.has_tried = wire_copy(c.prefs.reading), true
	problem: string
	if here.proxy == nil {
		here.relay, problem = relay_open(c.authority)
		if problem == "" do here.proxy, problem = proxy_open(here.relay, c.prefs.reading, nil, here_asked, here_tells, here_marks)
	} else {
		proxy_set_policy(here.proxy, c.prefs.reading)
	}
	if problem == "" {
		script := proxy_script_address(here.proxy, context.temp_allocator)
		if here.guard == nil do here.guard = system_proxy_guard_start(here.folder, script)
		problem = system_proxy_set(here.folder, script)
	}
	text_set(&c.reading_problem, problem)
	if problem != "" do here_close()
}

@(private = "file")
reading_here_stop :: proc() {
	wire_free(&here.tried)
	here.has_tried = false
	here_close()
}

// The setting first, so that nobody new comes.
@(private = "file")
here_close :: proc() {
	if here.relay == nil && here.proxy == nil do return
	system_proxy_restore(here.folder)
	system_proxy_guard_end(here.guard)
	here.guard = nil
	{
		sync.guard(&here.mutex)
		here.enforces = false
		for w in here.waiting do sync.sema_post(&w.comes)
	}
	proxy_close(here.proxy)
	relay_close(here.relay)
	here.proxy, here.relay = nil, nil
}

// On quitting. What it still has to say is there for a last `reading_here_take`.
reading_here_end :: proc() { reading_here_stop() }

reading_here_free :: proc() {
	for event in here.events do event_free(event)
	for &a in here.asks do wire_free(&a)
	delete(here.events); delete(here.asks); delete(here.over); delete(here.waiting)
	recent_free(&here.answered); recent_free(&here.own_ports)
	wire_free(&here.rules)
	delete(here.folder)
	here = {}
}

// What has happened since. On the main thread, when it was woken.
reading_here_take :: proc(e: ^Explorer) {
	events: [dynamic]Event
	asks: [dynamic]Ask
	over: [dynamic]u64
	{
		sync.guard(&here.mutex)
		events, asks, over = here.events, here.asks, here.over
		here.events, here.asks, here.over = {}, {}, {}
	}
	defer { delete(events); delete(asks); delete(over) }
	for event in events {
		if f, is_flow := event.(^Flow); is_flow do f.is_carried = true
		store_apply(e.store, event)
	}
	for ask in asks do ask_add(e, ask)
	for flow in over do ask_over(e, flow)
}

// Whether the question was one of these.
reading_here_answer :: proc(flow: u64, allows: bool) -> bool {
	sync.guard(&here.mutex)
	for w in here.waiting do if w.flow == flow {
		w.is_answered, w.allows = true, allows
		sync.sema_post(&w.comes)
		return true
	}
	return false
}

// Ice's own end of a connection that it carries for another program, which is shown as that program's.
reading_here_hides :: proc(event: Event) -> bool {
	f, is_flow := event.(^Flow)
	if !is_flow || f.is_inbound || f.program == nil || int(f.program.pid) != os.get_pid() do return false
	sync.guard(&here.mutex)
	return recent_get(&here.own_ports, f.local_port) != nil
}

// ── From the proxy's and the relay's threads ──

@(private = "file")
here_wake :: proc() {
	if here.wake_kind == 0 do return
	event := sdl.Event{type = sdl.EventType(here.wake_kind)}
	_ = sdl.PushEvent(&event)
}

@(private = "file")
here_tells :: proc(data: rawptr, event: Event) {
	was_empty: bool
	{
		sync.guard(&here.mutex)
		if len(here.events) >= EVENTS_MAX { event_free(event); return }
		was_empty = len(here.events) == 0
		append(&here.events, event)
	}
	if was_empty do here_wake()
}

@(private = "file")
here_marks :: proc(data: rawptr, socket: net.TCP_Socket) {
	// With an address of its own before it connects, nobody can see it before Ice knows that it is Ice's.
	place, err := net.bound_endpoint(socket)
	if err != nil || place.port == 0 {
		if net.bind(socket, {net.IP4_Any, 0}) != nil && net.bind(socket, {net.IP6_Any, 0}) != nil do return
		if place, err = net.bound_endpoint(socket); err != nil do return
	}
	sync.guard(&here.mutex)
	if recent_get(&here.own_ports, u16(place.port)) == nil do recent_add(&here.own_ports, u16(place.port), true)
}

// Which program this is, and whether it may.
@(private = "file")
here_asked :: proc(data: rawptr, asked: Proxy_Asked) -> (answer: Proxy_Answer) {
	pid: i32
	for row in tcp_rows() do if row.local_port == asked.client_port && address_is_loopback(row.local) { pid = row.pid; break }
	program := program_of(pid, 0)
	f, now := new(Flow), now_moment()
	f.id, f.started, f.last_moved, f.transport = flow_id_new(), now, now, .TCP
	f.program = program_clone(program)
	f.remote, f.remote_port = address_of_net(asked.server.address), u16(asked.server.port)
	if _, is_address := address_parse(asked.host); !is_address do f.host = strings.clone(asked.host)
	f.owner = owner_of(f.remote)
	answer = {flow = f.id, program = program}
	by := here_decide(f)
	if by != "" {
		answer.refuses = true
		f.state, f.ended, f.blocked_by = .Blocked, now_moment(), strings.clone(by)
	}
	here_tells(nil, f)
	return
}

// Who blocks it, "" when nobody does. In the temp allocator. It may wait for the reader.
@(private = "file")
here_decide :: proc(f: ^Flow) -> string {
	needs_signer: bool
	{
		sync.guard(&here.mutex)
		needs_signer = here.enforces && policy_needs_signer(&here.rules, f.program, now_moment())
	}
	// Reads its file, so not under the lock.
	if needs_signer do program_identify(f.program, true)
	key := fmt.tprintf("%s|%s|%d", f.program.path != "" ? f.program.path : f.program.name, flow_destination(f), f.remote_port)
	waiting := Waiting{flow = f.id}
	{
		sync.guard(&here.mutex)
		if !here.enforces do return ""
		decision, _ := policy_decide(&here.rules, opening_of(f), now_moment())
		if decision.is_drop do return decision.rule_name != "" ? strings.clone(decision.rule_name, context.temp_allocator) : "Blocked"
		if !policy_asks(&here.rules, opening_of(f), decision) do return ""
		if until := recent_get(&here.answered, key); until != nil && until^ > host_clock() do return ""
		now := now_moment()
		append(&here.asks, Ask{f.id, program_clone(f.program), strings.clone(f.host), f.remote, f.remote_port, now, now + ASK_SECONDS})
		append(&here.waiting, &waiting)
	}
	here_wake()
	sync.sema_wait_with_timeout(&waiting.comes, ASK_SECONDS * time.Second)
	sync.guard(&here.mutex)
	for w, i in here.waiting do if w == &waiting { unordered_remove(&here.waiting, i); break }
	append(&here.over, f.id)
	if waiting.is_answered && !waiting.allows do return "Ask Mode (User Denied)"
	if until := recent_get(&here.answered, key); until != nil do until^ = host_clock() + ANSWER_HOLDS
	else do recent_add(&here.answered, strings.clone(key), host_clock() + ANSWER_HOLDS)
	return ""
}
