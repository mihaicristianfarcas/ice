package ice

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import sdl "vendor:sdl3"

// Numbers for other programs on this computer, off until the reader turns it on:
//   GET /metrics  what is open, blocked and moved, in the format of Prometheus
//   GET /events   every connection that begins, one JSON object on a line, for as long as somebody reads
//   GET /health   whether Ice is there
//
// It listens at 127.0.0.1 alone, so nobody on the network can reach it. A web page can still make the browser here ask, by
// pointing a name of its own at 127.0.0.1. So a request that names a host has to name this computer.
//
// One thread owns every socket and waits for all of them at once. The numbers belong to the main thread, which counts them
// when somebody asks, and not before.

METRICS_PORT :: 9464
METRICS_PORT_TEXT :: "9464"
METRICS_EVENT_READERS_MAX :: 16
METRICS_ASKING_MAX :: 64 // connections that don't have their answer yet. Programs here could open any number of them
METRICS_REQUEST_MAX :: 16_384
METRICS_WAITING_MAX :: 8 << 20 // for one reader of /events. One that falls this far behind is cut off, and can come back
METRICS_PATIENCE :: 10 * time.Second // for a connection that asks nothing, or doesn't take its answer
METRICS_APPS_MAX :: 25

Metrics_App :: struct { key, name: string, out, inn: u64, open: int }

// The texts are those of the connections, or live in the temporary allocator.
Metrics_Numbers :: struct {
	open, all, blocked, flagged, critical: int,
	out, inn:           u64,
	rate_out, rate_in:  f64, // bytes a second, since somebody asked before
	service_memory:     u64, // 0: nobody said
	apps:               []Metrics_App,
}

Metrics :: struct {
	allocator:   runtime.Allocator,
	thread:      ^thread.Thread,
	waker:       Waker,
	listener:    net.TCP_Socket,
	port:        int,
	patience:    time.Duration,
	knock:       proc(m: ^Metrics), // tells the main thread that somebody asks for numbers. From the metrics' thread
	wake_kind:   u32,
	wants:       bool, // these three are atomic
	readers:     int,
	is_over:     bool,

	mutex:       sync.Mutex, // for the four below, which the main thread hands over
	lines:       [dynamic]u8, // connections that began
	text:        string,
	open:        int,
	has_text:    bool,
	is_behind:   bool, // more began than could be handed over

	// Only the main thread.
	asked_at:    Moment,
	was:         [2]u64,
	rate:        [2]f64,
}

// ── From the main thread ──

@(private = "file")
serving: ^Metrics
@(private = "file")
service_memory: u64

// Turns it on or off. `problem` says why it can't be turned on, in words for the reader.
metrics_serve :: proc(e: ^Explorer, is_on: bool) -> (problem: string) {
	if is_on == (serving != nil) do return
	if !is_on { metrics_close(serving); serving = nil; return }
	serving, problem = metrics_open(METRICS_PORT, app.wake_kind, proc(m: ^Metrics) {
		event := sdl.Event{type = sdl.EventType(m.wake_kind)}
		_ = sdl.PushEvent(&event)
	})
	if serving != nil do metrics_begin(serving, e.store)
	return
}

// Each time events have been taken, and whenever the event `wake_kind` comes: hands over what began and what was asked for.
metrics_attend :: proc(s: ^Store, started: []u64 = nil) { if serving != nil do metrics_give(serving, s, started) }

// What the service last said of itself.
metrics_note_service :: proc(status: Service_Status) { service_memory = status.memory }

metrics_begin :: proc(m: ^Metrics, s: ^Store) { m.asked_at, m.was = now_moment(), {s.moved_out, s.moved_in} }

metrics_give :: proc(m: ^Metrics, s: ^Store, started: []u64) {
	lines: [dynamic]u8
	lines.allocator = context.temp_allocator
	if sync.atomic_load(&m.readers) > 0 do for id in started {
		f := store_flow(s, id)
		if f == nil do continue
		append(&lines, json_line(whole_flow(f)))
		append(&lines, '\n')
	}
	text: string
	open: int
	is_asked := sync.atomic_exchange(&m.wants, false)
	if is_asked {
		numbers := metrics_count(m, s, now_moment())
		text, open = strings.clone(metrics_text(numbers)), numbers.open
	}
	if !is_asked && len(lines) == 0 do return
	{
		sync.guard(&m.mutex)
		if len(m.lines) + len(lines) > METRICS_WAITING_MAX do m.is_behind = true
		else do append(&m.lines, ..lines[:])
		if is_asked {
			delete(m.text)
			m.text, m.open, m.has_text = text, open, true
		}
	}
	waker_ring(m.waker)
}

metrics_count :: proc(m: ^Metrics, s: ^Store, now: Moment) -> (n: Metrics_Numbers) {
	context.allocator = context.temp_allocator
	// Two who ask at once hear the same.
	if seconds := now - m.asked_at; seconds >= 1 {
		m.rate = {f64(s.moved_out - m.was[0]) / seconds, f64(s.moved_in - m.was[1]) / seconds}
		m.asked_at, m.was = now, {s.moved_out, s.moved_in}
	}
	n.rate_out, n.rate_in, n.service_memory = m.rate[0], m.rate[1], service_memory
	apps: [dynamic]Metrics_App
	at: map[string]int
	for f in s.flows {
		key := program_app_key(f.program)
		i, is_known := at[key]
		if !is_known { i = len(apps); at[key] = i; append(&apps, Metrics_App{key = key, name = f.program.name}) }
		n.all += 1
		n.out += f.out
		n.inn += f.inn
		apps[i].out += f.out
		apps[i].inn += f.inn
		if f.state == .Active { n.open += 1; apps[i].open += 1 }
		if flow_is_blocked(f) do n.blocked += 1
		if f.flags != {} do n.flagged += 1
		for flag in f.flags do if finding_severity(f, flag) >= .Warning { n.critical += 1; break }
	}
	slice.sort_by(apps[:], proc(a, b: Metrics_App) -> bool {
		if a.open != b.open do return a.open > b.open
		return a.out + a.inn != b.out + b.inn ? a.out + a.inn > b.out + b.inn : a.key < b.key
	})
	n.apps = apps[:min(METRICS_APPS_MAX, len(apps))]
	return
}

metrics_text :: proc(n: Metrics_Numbers) -> string {
	b := strings.builder_make(context.temp_allocator)
	one :: proc(b: ^strings.Builder, name, kind, help: string, value: $T, format := "%s %v\n") {
		fmt.sbprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
		fmt.sbprintf(b, format, name, value)
	}
	one(&b, "ice_flows_active", "gauge", "Currently active tracked network flows.", n.open)
	one(&b, "ice_flows_total", "gauge", "Recorded flows in the live buffer.", n.all)
	one(&b, "ice_flows_blocked_total", "counter", "Blocked flows observed.", n.blocked)
	one(&b, "ice_alerts_flagged_total", "gauge", "Flagged flows with anomalies.", n.flagged)
	one(&b, "ice_alerts_critical_total", "gauge", "Critical/warning alert count.", n.critical)
	one(&b, "ice_bytes_in_total", "counter", "Cumulative inbound bytes.", n.inn)
	one(&b, "ice_bytes_out_total", "counter", "Cumulative outbound bytes.", n.out)
	one(&b, "ice_rate_in_bytes_per_sec", "gauge", "Current inbound rate in bytes/sec.", n.rate_in, "%s %.2f\n")
	one(&b, "ice_rate_out_bytes_per_sec", "gauge", "Current outbound rate in bytes/sec.", n.rate_out, "%s %.2f\n")
	// Left out while nobody says it: a 0 would be a number that somebody measured.
	if n.service_memory > 0 do one(&b, "ice_extension_memory_bytes", "gauge", "Memory of the part of Ice that sees every connection.", n.service_memory)
	if len(n.apps) > 0 do strings.write_string(&b, "# HELP ice_app_bytes_total Per-application transferred bytes by direction.\n# TYPE ice_app_bytes_total counter\n")
	for a in n.apps {
		// Two of one name would be one line there twice, and then nothing here could be read.
		has_twin := false
		for other in n.apps do has_twin |= other.name == a.name && other.key != a.key
		label := strings.builder_make(context.temp_allocator)
		for r in visible(has_twin ? fmt.tprintf("%s (%s)", a.name, a.key) : a.name, 500) {
			if r == '\\' || r == '"' do strings.write_byte(&label, '\\')
			strings.write_rune(&label, r)
		}
		fmt.sbprintf(&b, "ice_app_bytes_total{{app=\"%s\",direction=\"in\"}} %d\n", strings.to_string(label), a.inn)
		fmt.sbprintf(&b, "ice_app_bytes_total{{app=\"%s\",direction=\"out\"}} %d\n", strings.to_string(label), a.out)
	}
	return strings.to_string(b)
}

// ── What is asked ──

Metrics_Question :: enum u8 { Metrics, Health, Events, Nothing_There, Not_Allowed, Not_Here }

// The first lines of a request, up to the empty one.
metrics_question :: proc(request: string) -> Metrics_Question {
	rest := request
	first, _ := strings.split_iterator(&rest, "\r\n")
	parts := strings.fields(first, context.temp_allocator)
	if len(parts) < 2 || parts[0] != "GET" do return .Not_Allowed
	hosts := 0
	for line in strings.split_iterator(&rest, "\r\n") {
		if line == "" do break
		colon := strings.index_byte(line, ':')
		if colon < 0 || !strings.equal_fold(line[:colon], "host") do continue
		hosts += 1
		if hosts > 1 || !metrics_is_here(line[colon + 1:]) do return .Not_Here
	}
	path, _, _ := strings.partition(parts[1], "?")
	switch path {
	case "/metrics": return .Metrics
	case "/health": return .Health
	case "/events": return .Events
	}
	return .Nothing_There
}

// Addresses, and names that nobody on the internet can hand out: a page can't point one of these at this computer.
metrics_is_here :: proc(host: string) -> bool {
	name := strings.to_lower(strings.trim_space(host), context.temp_allocator)
	if strings.has_prefix(name, "[") {
		end := strings.index_byte(name, ']')
		if end < 0 do return false
		_, is_address := address_parse(name[1:end])
		return is_address
	}
	if colon := strings.last_index_byte(name, ':'); colon >= 0 do name = name[:colon]
	name = strings.trim_suffix(name, ".")
	if name == "localhost" || strings.has_suffix(name, ".localhost") || strings.has_suffix(name, ".internal") do return true
	_, is_address := address_parse(name)
	return is_address
}

// ── The thread with the sockets ──

@(private = "file")
Client_State :: enum u8 { Asking, Wants_Metrics, Wants_Health, Reads_Events, Takes_Answer, Leaves }

@(private = "file")
Client :: struct {
	socket: net.TCP_Socket,
	state:  Client_State,
	input:  [dynamic]u8,
	output: [dynamic]u8,
	sent:   int, // of the output
	until:  time.Tick, // unless it reads events
	is_over: bool,
}

// `port` 0: any that is free, which is then in `port`. `patience` is only another one in tests.
metrics_open :: proc(port: int, wake_kind: u32, knock: proc(m: ^Metrics), patience := METRICS_PATIENCE) -> (m: ^Metrics, problem: string) {
	listener, err := net.listen_tcp({net.IP4_Loopback, port}, 64)
	if err != nil {
		if bind, is_bind := err.(net.Bind_Error); is_bind && bind == .Address_In_Use do return nil, fmt.tprintf("Another program already uses port %d, so Ice can’t share its numbers there.", port)
		return nil, fmt.tprintf("Ice can’t listen on port %d here.", port)
	}
	place, place_err := net.bound_endpoint(listener)
	waker, has_waker := waker_make()
	if place_err != nil || !has_waker || net.set_blocking(listener, false) != nil {
		if has_waker do waker_free(waker)
		net.close(listener)
		return nil, fmt.tprintf("Ice can’t listen on port %d here.", port)
	}
	socket_keep_to_ice(listener)
	m = new(Metrics)
	m.allocator = context.allocator
	m.listener, m.port, m.waker, m.wake_kind, m.knock, m.patience = listener, place.port, waker, wake_kind, knock, patience
	m.thread = thread.create_and_start_with_poly_data(m, metrics_run)
	return
}

metrics_close :: proc(m: ^Metrics) {
	sync.atomic_store(&m.is_over, true)
	waker_ring(m.waker)
	thread.join(m.thread)
	thread.destroy(m.thread)
	net.close(m.listener)
	waker_free(m.waker)
	delete(m.lines)
	delete(m.text)
	free(m)
}

@(private = "file")
metrics_run :: proc(m: ^Metrics) {
	context.allocator = m.allocator
	clients: [dynamic]^Client
	defer {
		for c in clients do client_free(c)
		delete(clients)
	}
	rests_until: time.Tick // when nothing more could be accepted
	for {
		free_all(context.temp_allocator)
		now := time.tick_now()
		is_resting := time.tick_diff(now, rests_until) > 0
		wait := is_resting ? time.tick_diff(now, rests_until) : time.Duration(-1)
		waits := make([dynamic]Socket_Wait, context.temp_allocator)
		append(&waits, Socket_Wait{waker_socket(m.waker), true, false}, Socket_Wait{net.Socket(m.listener), !is_resting, false})
		for c in clients {
			// Until its numbers are there, nothing it does matters. The system passes over a socket of -1.
			is_waiting := c.state == .Wants_Metrics || c.state == .Wants_Health
			append(&waits, Socket_Wait{is_waiting ? net.Socket(-1) : net.Socket(c.socket), c.state != .Takes_Answer && !is_waiting, c.sent < len(c.output)})
			if c.state == .Reads_Events do continue
			left := max(0, time.tick_diff(now, c.until))
			wait = wait < 0 ? left : min(wait, left)
		}
		sockets_wait(waits[:], wait < 0 ? -1 : int(wait / time.Millisecond) + 1)
		if sync.atomic_load(&m.is_over) do return
		if waits[0].reads { waker_hush(m.waker); take_from_main(m, clients[:]) }
		now = time.tick_now()
		for c, i in clients {
			w := waits[i + 2]
			if w.reads do client_read(m, c, clients[:])
			if !c.is_over && w.writes do client_write(m, c)
			if c.state != .Reads_Events && time.tick_diff(now, c.until) <= 0 do c.is_over = true
		}
		if waits[1].reads && !take_new(m, &clients) do rests_until = time.tick_add(now, time.Second)
		readers := 0
		for i := 0; i < len(clients); {
			if clients[i].is_over { client_free(clients[i]); unordered_remove(&clients, i); continue }
			if clients[i].state == .Reads_Events do readers += 1
			i += 1
		}
		sync.atomic_store(&m.readers, readers)
	}
}

@(private = "file")
client_free :: proc(c: ^Client) {
	net.close(c.socket)
	delete(c.input)
	delete(c.output)
	free(c)
}

// False when the system has nothing left to give. The one that waits would ring again at once, so it is left alone a while.
@(private = "file")
take_new :: proc(m: ^Metrics, clients: ^[dynamic]^Client) -> bool {
	for {
		socket, _, err := net.accept_tcp(m.listener)
		#partial switch err {
		case .None:
		case .Would_Block: return true
		case .Aborted, .Interrupted: continue
		case: return false
		}
		asking := 0
		for c in clients do if c.state != .Reads_Events do asking += 1
		if asking >= METRICS_ASKING_MAX || net.set_blocking(socket, false) != nil { net.close(socket); continue }
		socket_keep_to_ice(socket)
		append(clients, new_clone(Client{socket = socket, until = time.tick_add(time.tick_now(), m.patience)}))
	}
}

@(private = "file")
client_read :: proc(m: ^Metrics, c: ^Client, clients: []^Client) {
	room: [4_096]u8
	n, err := net.recv_tcp(c.socket, room[:])
	if err == .Would_Block || err == .Interrupted do return
	if err != nil || n <= 0 { c.is_over = true; return }
	// Whatever else it says was not asked for.
	if c.state != .Asking do return
	append(&c.input, ..room[:n])
	if !strings.contains(string(c.input[:]), "\r\n\r\n") {
		if len(c.input) > METRICS_REQUEST_MAX do c.is_over = true
		return
	}
	switch question := metrics_question(string(c.input[:])); question {
	case .Metrics, .Health:
		c.state = question == .Metrics ? .Wants_Metrics : .Wants_Health
		if !sync.atomic_exchange(&m.wants, true) do m.knock(m)
	case .Events:
		readers := 0
		for other in clients do if other.state == .Reads_Events do readers += 1
		if readers >= METRICS_EVENT_READERS_MAX { client_answer(m, c, "503 Service Unavailable", "text/plain", "Too many local event subscribers\n"); return }
		c.state = .Reads_Events
		sync.atomic_store(&m.readers, readers + 1)
		append(&c.output, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson; charset=utf-8\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n")
		client_chunk(c, "{\"event\":\"connected\",\"service\":\"ice\"}\n")
	case .Not_Allowed: client_answer(m, c, "405 Method Not Allowed", "text/plain", "Method Not Allowed\n")
	case .Not_Here: client_answer(m, c, "403 Forbidden", "text/plain", "Ask for 127.0.0.1 or localhost\n")
	case .Nothing_There: client_answer(m, c, "404 Not Found", "text/plain", "Ice Local Telemetry Exporter (loopback only)\nEndpoints: /metrics (Prometheus), /events (NDJSON stream), /health\n")
	}
	client_write(m, c)
}

@(private = "file")
client_answer :: proc(m: ^Metrics, c: ^Client, status, type, body: string) {
	append(&c.output, fmt.tprintf("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, type, len(body), body))
	c.state, c.until = .Takes_Answer, time.tick_add(time.tick_now(), m.patience)
}

@(private = "file")
client_chunk :: proc(c: ^Client, body: string) {
	if len(c.output) - c.sent >= METRICS_WAITING_MAX { c.is_over = true; return }
	// What was sent makes room, once it is worth moving the rest.
	if c.sent > 1 << 16 { remove_range(&c.output, 0, c.sent); c.sent = 0 }
	append(&c.output, fmt.tprintf("%x\r\n", len(body)))
	append(&c.output, body)
	append(&c.output, "\r\n")
}

@(private = "file")
client_write :: proc(m: ^Metrics, c: ^Client) {
	for c.sent < len(c.output) {
		n, err := net.send_tcp(c.socket, c.output[c.sent:min(len(c.output), c.sent + 1 << 18)])
		c.sent += max(0, n)
		if err == .Would_Block || err == .Interrupted do return
		if err != nil { c.is_over = true; return }
		if n <= 0 do return
	}
	clear(&c.output)
	c.sent = 0
	if c.state != .Takes_Answer do return
	// Closing at once would throw away what the other side hasn't read yet if it also sent more than was read here. So this
	// says that it is done, and waits a moment for the other side to go.
	_ = net.shutdown(c.socket, .Send)
	c.state, c.until = .Leaves, time.tick_add(time.tick_now(), min(m.patience, time.Second))
}

@(private = "file")
take_from_main :: proc(m: ^Metrics, clients: []^Client) {
	lines: [dynamic]u8
	text: string
	open: int
	has_text, is_behind: bool
	{
		sync.guard(&m.mutex)
		lines, m.lines = m.lines, {}
		text, m.text = m.text, ""
		open, has_text, m.has_text = m.open, m.has_text, false
		is_behind, m.is_behind = m.is_behind, false
	}
	defer { delete(lines); delete(text) }
	readers := 0
	for c in clients do if c.state == .Reads_Events {
		readers += 1
		// A gap that nobody mentions would look like silence.
		if is_behind do c.is_over = true
		else if len(lines) > 0 { client_chunk(c, string(lines[:])); client_write(m, c) }
	}
	if has_text do for c in clients {
		#partial switch c.state {
		case .Wants_Metrics: client_answer(m, c, "200 OK", "text/plain; version=0.0.4; charset=utf-8", text)
		case .Wants_Health: client_answer(m, c, "200 OK", "application/json; charset=utf-8", fmt.tprintf(`{{"status":"ok","service":"ice","activeFlows":%d,"eventSubscribers":%d}}` + "\n", open, readers))
		case: continue
		}
		client_write(m, c)
	}
}
