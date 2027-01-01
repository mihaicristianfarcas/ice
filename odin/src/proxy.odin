package ice

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

// The way to the relay on a system that can't hand a connection over: a proxy that programs use because the system tells them
// to. Only programs on this computer reach it.
//
// It finds out where a program wants to go and which one it is, and then the relay has the connection. What the reader didn't
// ask for passes unread. The system gets a script from here, not a fixed address: with the script, everything goes on without
// Ice when Ice is gone, and what is never read doesn't come here in the first place.

ADDRESSES_MAX :: 16

Proxy_Asked :: struct {
	client_port: u16, // the program's own end, by which the system's list of connections knows it
	host:        string, // lower case, or an address
	server:      net.Endpoint, // where Ice will try first
}

Proxy_Answer :: struct {
	flow:    u64,
	program: ^Program, // nil: nobody knows. The proxy frees it
	refuses: bool, // a rule blocks it. The app hears that it may not
}

Proxy :: struct {
	allocator: runtime.Allocator,
	relay:     ^Relay,
	data:      rawptr,
	asks:      proc(data: rawptr, asked: Proxy_Asked) -> Proxy_Answer,
	tells:     proc(data: rawptr, event: Event),
	marks:     proc(data: rawptr, socket: net.TCP_Socket), // see `Relayed`
	socket:    net.TCP_Socket,
	port:      int,
	waker:     Waker,
	thread:    ^thread.Thread,
	users:     int, // atomic: the owner, and one for each errand. The last one frees it

	mutex:     sync.Mutex, // for the rest
	is_over:   bool,
	policies:  [dynamic]^Reading_Policy, // the last one counts. The others may still be in use by a connection
	errands:   int,
	calling:   sync.Wait_Group, // errands that are using `asks` or the relay
}

@(private = "file")
HEAD_MAX :: 64 * 1024
@(private = "file")
GUESTS_MAX :: 512 // that haven't said yet what they want
@(private = "file")
GUEST_PATIENCE :: 60 * time.Second // browsers open one ahead of time
@(private = "file")
ERRANDS_MAX :: 64

@(private = "file")
Guest :: struct { socket: net.TCP_Socket, port: u16, since: time.Tick, held: [dynamic]u8, searched: int, is_whole: bool }

// `asks` and `tells` come from threads of the proxy and the relay, several at once. `asks` may take a moment.
proxy_open :: proc(relay: ^Relay, policy: Reading_Policy, data: rawptr, asks: proc(data: rawptr, asked: Proxy_Asked) -> Proxy_Answer, tells: proc(data: rawptr, event: Event), marks: proc(data: rawptr, socket: net.TCP_Socket) = nil) -> (proxy: ^Proxy, problem: string) {
	// An errand can end after whoever opened the proxy, and after their allocator.
	context.allocator = runtime.heap_allocator()
	socket, err := net.listen_tcp({net.IP4_Loopback, 0})
	if err != nil do return nil, "This system doesn’t let Ice open its proxy."
	place, _ := net.bound_endpoint(socket)
	waker, ok := waker_make()
	if !ok || net.set_blocking(socket, false) != nil {
		if ok do waker_free(waker)
		net.close(socket)
		return nil, "This system gives Ice no more connections."
	}
	socket_keep_to_ice(socket)
	p := new(Proxy)
	p^ = {allocator = context.allocator, relay = relay, data = data, asks = asks, tells = tells, marks = marks, socket = socket, port = place.port, waker = waker, users = 1}
	proxy_set_policy(p, policy)
	p.thread = thread.create_and_start_with_poly_data(p, proxy_run)
	if p.thread == nil { net.close(socket); proxy_leave(p); return nil, "This system gives Ice no more threads." }
	return p, ""
}

// Before `relay_close`. What the relay has already goes on.
proxy_close :: proc(p: ^Proxy) {
	if p == nil do return
	{
		sync.guard(&p.mutex)
		p.is_over = true
	}
	waker_ring(p.waker)
	thread.join(p.thread)
	thread.destroy(p.thread)
	sync.wait_group_wait(&p.calling)
	proxy_leave(p) // somebody may still wait for the address of a name, and then goes away without touching anything
}

// Counts for new connections. The system has to be told the new address of the script, because it keeps the old one's text.
proxy_set_policy :: proc(p: ^Proxy, policy: Reading_Policy) {
	context.allocator = p.allocator
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, policy)
	copied, _ := wire_take(Reading_Policy, bytes[:])
	sync.guard(&p.mutex)
	append(&p.policies, new_clone(copied))
}

// What the system is told, see `system_proxy_set`.
proxy_script_address :: proc(p: ^Proxy, allocator := context.allocator) -> string {
	sync.guard(&p.mutex)
	return fmt.aprintf("http://127.0.0.1:%d/ice-%d.pac", p.port, len(p.policies), allocator = allocator)
}

@(private = "file")
proxy_leave :: proc(p: ^Proxy) {
	if sync.atomic_sub(&p.users, 1) > 1 do return
	context.allocator = p.allocator
	for policy in p.policies { wire_free(policy); free(policy) }
	delete(p.policies)
	waker_free(p.waker)
	free(p)
}

// ── Listening ──

@(private = "file")
proxy_run :: proc(p: ^Proxy) {
	context.allocator = p.allocator
	guests: [dynamic]Guest
	defer {
		for g in guests { net.close(g.socket); delete(g.held) }
		delete(guests)
		net.close(p.socket)
	}
	piece := make([]u8, 16 * 1024)
	defer delete(piece)
	waits := make([dynamic]Socket_Wait)
	defer delete(waits)
	for {
		free_all(context.temp_allocator)
		has_room: bool
		{
			sync.guard(&p.mutex)
			if p.is_over do return
			has_room = p.errands < ERRANDS_MAX
		}
		next := max(time.Duration)
		for i := 0; i < len(guests); {
			g := &guests[i]
			left := GUEST_PATIENCE - time.tick_since(g.since)
			switch {
			case g.is_whole && has_room:
				has_room = proxy_send_errand(p, g)
			case !g.is_whole && left <= 0:
				net.close(g.socket)
				delete(g.held)
			case:
				if !g.is_whole do next = min(next, left)
				i += 1
				continue
			}
			unordered_remove(&guests, i)
		}
		clear(&waits)
		append(&waits, Socket_Wait{waker_socket(p.waker), true, false})
		// With too many of them, the next one waits in the system's own line.
		append(&waits, Socket_Wait{net.Socket(p.socket), len(guests) < GUESTS_MAX, false})
		for g in guests do if !g.is_whole do append(&waits, Socket_Wait{net.Socket(g.socket), true, false})
		sockets_wait(waits[:], next == max(time.Duration) ? -1 : int(next / time.Millisecond) + 1)

		if waits[0].reads do waker_hush(p.waker)
		count := len(guests)
		if waits[1].reads {
			if socket, from, err := net.accept_tcp(p.socket); err == nil {
				socket_keep_to_ice(socket)
				_ = net.set_blocking(socket, false)
				append(&guests, Guest{socket = socket, port = u16(from.port), since = time.tick_now()})
			} else if err != .Would_Block do time.sleep(50 * time.Millisecond) // out of sockets: it would only fail again at once
		}
		at := 2
		gone := make([dynamic]int, context.temp_allocator)
		for &g, i in guests[:count] {
			if g.is_whole do continue
			is_ready := waits[at].reads
			at += 1
			if !is_ready do continue
			n, err := net.recv_tcp(g.socket, piece)
			if err == .Would_Block do continue
			if err != nil || n == 0 { append(&gone, i); continue }
			append(&g.held, ..piece[:n])
			// It only looks at what is new, or a head in single bytes would be read a thousand times over.
			g.is_whole = len(g.held) > HEAD_MAX || strings.contains(string(g.held[max(0, g.searched - 3):]), "\r\n\r\n")
			g.searched = len(g.held)
		}
		#reverse for i in gone {
			net.close(guests[i].socket)
			delete(guests[i].held)
			unordered_remove(&guests, i)
		}
	}
}

// ── One program's wish ──

@(private = "file")
Errand :: struct { proxy: ^Proxy, socket: net.TCP_Socket, port: u16, held: [dynamic]u8, policy: ^Reading_Policy, number: int }

// Finding an address takes time, so each one has a thread for that. Afterwards the relay has it.
@(private = "file")
proxy_send_errand :: proc(p: ^Proxy, g: ^Guest) -> (has_room: bool) {
	e := new_clone(Errand{proxy = p, socket = g.socket, port = g.port, held = g.held})
	sync.atomic_add(&p.users, 1)
	{
		sync.guard(&p.mutex)
		p.errands += 1
		has_room = p.errands < ERRANDS_MAX
		e.policy, e.number = p.policies[len(p.policies) - 1], len(p.policies)
	}
	run :: proc(e: ^Errand) {
		p := e.proxy
		context.allocator = p.allocator
		errand_run(e)
		delete(e.held)
		free(e)
		{
			sync.guard(&p.mutex)
			p.errands -= 1
			if p.errands == ERRANDS_MAX - 1 do waker_ring(p.waker) // somebody waits for room
		}
		proxy_leave(p)
		free_all(context.temp_allocator)
	}
	if thread.create_and_start_with_poly_data(e, run, self_cleanup = true) == nil do run(e)
	return
}

// Until `proxy_end_call`, the proxy's owner is still there.
@(private = "file")
proxy_begin_call :: proc(p: ^Proxy) -> bool {
	sync.guard(&p.mutex)
	if p.is_over do return false
	sync.wait_group_add(&p.calling, 1)
	return true
}

@(private = "file")
errand_run :: proc(e: ^Errand) {
	p := e.proxy
	wish, answer := proxy_read_head(e.held[:])
	if wish.host == "" {
		if wish.asks_script do answer = proxy_script_answer(e.policy^, p.port)
		errand_say(e, answer)
		return
	}
	servers: []net.Endpoint
	defer delete(servers)
	if address, is_address := address_parse(wish.host); is_address do servers = slice.clone([]net.Endpoint{{address_to_net(address), wish.port}})
	else do servers = addresses_find(wish.host, wish.port)
	if len(servers) == 0 { errand_say(e, ANSWER_UNREACHED); return }
	// It would call itself for ever.
	if wish.port == p.port do for s in servers do if address_is_loopback(address_of_net(s.address)) { errand_say(e, ANSWER_NOT_HERE); return }

	if !proxy_begin_call(p) { net.close(e.socket); return }
	defer sync.wait_group_done(&p.calling)
	decided := p.asks(p.data, {e.port, wish.host, servers[0]})
	defer if decided.program != nil do program_free(decided.program)
	if decided.refuses { errand_say(e, ANSWER_BLOCKED); return }
	nobody: Program // a site can be read all the same
	program := decided.program != nil ? decided.program : &nobody
	relay_take(p.relay, {
		flow = decided.flow, client = e.socket, server = servers[0], others = servers[1:], host = wish.host, policy = e.policy,
		first = wish.first, rest = wish.rest, tells = p.tells, data = p.data, marks = p.marks, program = program,
		passes = !reading_wants(e.policy^, program, wish.host, u16(wish.port)),
		opens = wish.is_tunnel ? "HTTP/1.1 200 Connection established\r\n\r\n" : "", refuses = ANSWER_UNREACHED,
	})
}

@(private = "file")
errand_say :: proc(e: ^Errand, answer: string) {
	_ = net.set_blocking(e.socket, true)
	_ = net.set_option(e.socket, .Send_Timeout, 5 * time.Second)
	_ = net.set_option(e.socket, .Receive_Timeout, time.Second)
	_, _ = net.send_tcp(e.socket, transmute([]u8)answer)
	_ = net.shutdown(e.socket, .Send)
	// Closing while something is unread would take the answer back.
	piece: [4096]u8
	for _ in 0 ..< 16 do if n, err := net.recv_tcp(e.socket, piece[:]); n <= 0 || err != nil do break
	net.close(e.socket)
}

@(private = "file")
ANSWER_BLOCKED :: "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nIce blocked this connection.\n"
@(private = "file")
ANSWER_UNREACHED :: "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nThis server can’t be reached.\n"
@(private = "file")
ANSWER_WRONG :: "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
@(private = "file")
ANSWER_NOT_HERE :: "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

// ── What a program asks a proxy ──

Proxy_Wish :: struct {
	host:        string, // "" when it is nothing to go to
	port:        int,
	is_tunnel:   bool, // CONNECT: from now on the bytes are between the app and the server
	first:       []u8, // what the server gets to begin with
	rest:        Request_Rest,
	asks_script: bool,
}

// Everything in it comes from a program that may be up to something. Two ways to read a request are one too many, so whatever
// is unclear is refused. The result is in the temporary allocator, or a part of `held`.
proxy_read_head :: proc(held: []u8) -> (wish: Proxy_Wish, refusal: string) {
	refusal = ANSWER_WRONG
	end := strings.index(string(held[:min(len(held), HEAD_MAX)]), "\r\n\r\n")
	if end < 0 do return
	head, rest := string(held[:end]), held[end + 4:]
	first := head
	if at := strings.index(head, "\r\n"); at >= 0 do first, head = head[:at], head[at + 2:]
	else do head = ""
	for b in transmute([]u8)first do if b <= 32 && b != ' ' || b == 127 do return
	words := strings.split(first, " ", context.temp_allocator)
	if len(words) != 3 || words[0] == "" || words[1] == "" || words[2] != "HTTP/1.1" && words[2] != "HTTP/1.0" do return
	method, target := words[0], words[1]

	if method == "CONNECT" {
		if strings.last_index_byte(target, ':') < 0 do return
		host, port, is_place := proxy_place(target, 0)
		if !is_place do return
		return {host = host, port = port, is_tunnel = true, first = rest}, ""
	}
	if target[0] == '/' {
		if method == "GET" && strings.has_prefix(target, "/ice-") && strings.has_suffix(target, ".pac") do return {asks_script = true}, ""
		return {}, ANSWER_NOT_HERE
	}
	if len(target) < 8 || !strings.equal_fold(target[:7], "http://") do return
	place, path := target[7:], "/"
	if at := strings.index_any(place, "/?"); at >= 0 {
		path = place[at:]
		if place[at] == '?' do path = strings.concatenate({"/", path}, context.temp_allocator)
		place = place[:at]
	}
	host, port, is_place := proxy_place(place, 80)
	if !is_place do return

	out := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&out, "%s %s %s\r\nHost: %s\r\n", method, path, words[2], place)
	amount: string
	is_chunked: bool
	for line in strings.split_iterator(&head, "\r\n") {
		at := strings.index_byte(line, ':')
		if at <= 0 || strings.contains_any(line, "\r\n\x00") do return
		name, value := line[:at], strings.trim(line[at + 1:], " \t")
		if strings.contains_any(name, " \t") do return // also a line that goes on from the one before
		switch strings.to_lower(name, context.temp_allocator) {
		case "host", "connection", "keep-alive", "upgrade", "te", "proxy-connection", "proxy-authorization", "proxy-authenticate": continue // meant for the proxy
		case "content-length":
			if amount != "" && amount != value || value == "" do return
			amount = value
		case "transfer-encoding":
			if is_chunked || !strings.equal_fold(value, "chunked") do return
			is_chunked = true
		}
		strings.write_string(&out, line)
		strings.write_string(&out, "\r\n")
	}
	// After one request the connection ends, because the next one could be for somebody else.
	strings.write_string(&out, "Connection: close\r\n\r\n")
	if is_chunked && amount != "" do return
	wish.rest.kind = is_chunked ? .Chunks : .Bytes
	for b in transmute([]u8)amount {
		if b < '0' || b > '9' || wish.rest.left > 1 << 58 do return {}, ANSWER_WRONG
		wish.rest.left = wish.rest.left * 10 + u64(b - '0')
	}
	if !request_takes(&wish.rest, rest) do return {}, ANSWER_WRONG
	strings.write_bytes(&out, rest)
	wish.host, wish.port, wish.first = host, port, out.buf[:]
	return wish, ""
}

@(private = "file")
proxy_place :: proc(text: string, usual: int) -> (host: string, port: int, ok: bool) {
	host, port = text, usual
	if at := strings.last_index_byte(text, ':'); at >= 0 && !strings.has_suffix(text, "]") {
		host, port = text[:at], 0
		digits := text[at + 1:]
		if len(digits) == 0 || len(digits) > 5 do return
		for b in transmute([]u8)digits {
			if b < '0' || b > '9' do return
			port = port * 10 + int(b - '0')
		}
	}
	if strings.has_prefix(host, "[") {
		if !strings.has_suffix(host, "]") do return
		host = host[1:len(host) - 1]
		if !strings.contains(host, ":") do return
	} else if strings.contains(host, ":") do return
	host = tls_name_of(host)
	return host, port, host != "" && port > 0 && port < 65_536
}

// Follows the body of one request, only to know where it ends.
Request_Rest :: struct {
	kind:  enum u8 { Open, Bytes, Chunks }, // Open: there is no end to look for
	stage: enum u8 { Size, Size_Line, Data, After_Data, Trailer, Over },
	left:  u64,
	count: int, // of digits, or of what is on this line
}

// Whether all of these bytes still belong to the request.
request_takes :: proc(r: ^Request_Rest, bytes: []u8) -> bool {
	switch r.kind {
	case .Open: return true
	case .Bytes:
		if u64(len(bytes)) > r.left do return false
		r.left -= u64(len(bytes))
		return true
	case .Chunks:
	}
	for i := 0; i < len(bytes); {
		b := bytes[i]
		switch r.stage {
		case .Size:
			if digit := hex_digit(b); digit >= 0 && r.count < 15 {
				r.left, r.count = r.left << 4 | u64(digit), r.count + 1
				break
			}
			if r.count == 0 || b != '\r' && b != ';' && b != ' ' do return false
			r.stage = .Size_Line
		case .Size_Line:
			if b == '\n' do r.stage, r.count = r.left > 0 ? .Data : .Trailer, 0
		case .Data:
			n := min(u64(len(bytes) - i), r.left)
			r.left -= n
			i += int(n)
			if r.left == 0 do r.stage = .After_Data
			continue
		case .After_Data:
			if b != (r.count == 0 ? '\r' : '\n') do return false
			r.count += 1
			if r.count == 2 do r.stage, r.count = .Size, 0
		case .Trailer:
			if b == '\n' {
				if r.count == 0 do r.stage = .Over
				r.count = 0
			} else if b != '\r' do r.count += 1
		case .Over: return false
		}
		i += 1
	}
	return true
}

// ── The script ──

// Which connections come to Ice, in the only language every system understands for this. When only sites are read, all others
// don't even come here. And whatever happens to Ice, they go on without it.
proxy_script :: proc(policy: Reading_Policy, port: int) -> string {
	b := strings.builder_make(context.temp_allocator)
	put_list :: proc(b: ^strings.Builder, name: string, sites: []string) {
		fmt.sbprintf(b, "var %s = {{", name)
		is_first := true
		for site in sites {
			clean := tls_name_of(site) // only letters, digits, dots, colons and dashes are left of it
			if clean == "" do continue
			fmt.sbprintf(b, "%s\"%s\":1", is_first ? "" : ",", clean)
			is_first = false
		}
		strings.write_string(b, "};\n")
	}
	put_list(&b, "except", policy.except)
	put_list(&b, "sites", policy.sites)
	has_apps := len(policy.bundle_ids) + len(policy.paths) > 0
	fmt.sbprintf(&b, `function isIn(list, host) {{
	for (;;) {{
		if (list.hasOwnProperty(host)) return true;
		var at = host.indexOf(".");
		if (at < 0) return false;
		host = host.substring(at + 1);
	}}
}}
function FindProxyForURL(url, host) {{
	host = host.toLowerCase().replace(/^\[|\]$|\.$/g, "");
	if (host == "localhost" || host == "::1" || host.substring(0, 4) == "127." || isIn(except, host)) return "DIRECT";
	if (%v || isIn(sites, host)) return "PROXY 127.0.0.1:%d; DIRECT";
	return "DIRECT";
}}
`, policy.is_on && has_apps, port)
	if !policy.is_on do return "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"
	return strings.to_string(b)
}

@(private = "file")
proxy_script_answer :: proc(policy: Reading_Policy, port: int) -> string {
	script := proxy_script(policy, port)
	return fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n%s", len(script), script)
}
