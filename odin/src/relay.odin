package ice

import "base:runtime"
import ffi "core:c"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

// Connections that the reader asked Ice to read along with.
//
// Ice opens the connection to the server itself, checks who the server is as strictly as the system does, and gives the app a
// certificate of its own. What it promises:
//
// - The server is the one at the address the app chose, and has to prove its name. If it can't, nothing is sent to it.
// - What Ice can't or may not read passes as it came: names on the exception list, apps that only believe one certificate,
//   servers that ask who the app is, and everything that is neither TLS nor HTTP.
// - Each side only gets what the other one sent. A side that is slow slows the other down, and nothing piles up here.
// - When one side has finished talking, the other can still say what it has to. When a side breaks off without saying goodbye,
//   the other one sees that too, and isn't told that everything arrived.
//
// One thread serves all of them and never waits for one. OpenSSL works on memory only, see `tls.odin`.

// One connection that Ice reads along. The relay owns both sockets from here on, and ends them.
Relayed :: struct {
	flow:   u64,
	client: net.TCP_Socket, // from the app, nothing read from it yet
	server: net.Endpoint, // where the app wanted to go
	host:   string, // what the app or the lookup called it, "" when nobody did
	policy: ^Reading_Policy, // doesn't change while the relay has it
	first:  []u8, // read from the client already
	tells:  proc(data: rawptr, event: Event), // the receiver owns the event. From any thread
	data:   rawptr,
	marks:  proc(data: rawptr, socket: net.TCP_Socket), // before it connects, so that Ice doesn't catch its own connection. May be nil

	// The app may only be known by name, and then the first name in the greeting decides. With nil it was decided already.
	program: ^Program,
	passes:  bool, // isn't read at all, and only counted
	others:  []net.Endpoint, // more addresses of the same name, tried in turn. Only when Ice looked the name up for the app
	opens:   string, // what an app that asked for a proxy hears once the server is reached, before anything else
	refuses: string, // and what it hears when it can't be
	rest:    Request_Rest, // of a request that came through a proxy. The one after it could be for another server
}

Relay_Limits :: struct {
	opening:    f64, // An app that says nothing for this long waits for the server to speak first
	connect:    f64, // for one address when there are others
	handshake:  f64, // until the server is reached, and then again until both ends have agreed on their encryption
	last_words: f64, // once one side has finished, how long the other may be silent
	answered:   f64, // the same when the app has every answer it asked for
	forgives:   f64, // after an app didn't accept Ice's certificate for a site, this long until Ice tries again
}
RELAY_LIMITS :: Relay_Limits{opening = 1, connect = 4, handshake = 15, last_words = 60, answered = 1, forgives = 600}

RELAY_MAX :: 1_000 // connections at once. One more is refused
@(private = "file")
GREETING_MAX :: 64 * 1024
@(private = "file")
HELD_MAX :: 64 * 1024 // waits here for a slow side, about
@(private = "file")
TURN_MAX :: 512 * 1024 // for one connection, then it is another one's turn
@(private = "file")
TELL_EVERY :: 0.25 // seconds. A download would otherwise be told a thousand times a second
@(private = "file")
LEAVES_MAX :: 256
@(private = "file")
REFUSED_MAX :: 512
@(private = "file")
JUDGES_MAX :: 16

@(private = "file")
Leaf :: struct { certificate: rawptr, made_at: Moment, used: u64 }

@(private = "file")
Refused :: struct { until: f64, why: string } // `why` is a constant

@(private = "file")
Verdict :: struct { number: u64, is_trusted: bool, why: string } // `why` is owned

Relay :: struct {
	allocator: runtime.Allocator,
	thread:    ^thread.Thread,
	waker:     Waker,
	limits:    Relay_Limits,
	started:   time.Tick,

	mutex:     sync.Mutex, // for the next three
	arrivals:  [dynamic]^Relay_Conn,
	verdicts:  [dynamic]Verdict,
	count:     int, // with the arrivals
	is_over:   bool, // atomic
	judges:    sync.Wait_Group,

	// Only for the thread.
	tls:         ^Tls,
	signer:      Authority_Signer,
	to_servers, to_apps: rawptr, // SSL_CTX
	root, leaf_key: rawptr,
	asks_system: bool,
	leaves:      map[string]Leaf,
	refused:     map[string]Refused,
	conns:       [dynamic]^Relay_Conn,
	judging:     int,
	last_number: u64,
	scratch:     []u8,
	now:         f64, // seconds since the relay began
}

@(private = "file")
Stage :: enum u8 {
	Greeting, // the app hasn't said yet what it wants
	Meeting, // TLS with the server
	Judging, // the system is asked whether the server is who it says
	Answering, // TLS with the app
	Moving,
}

@(private = "file")
Side :: struct {
	socket:       net.TCP_Socket,
	is_open:      bool,
	tls:          Tls_End,
	out:          [dynamic]u8, // on its way to this side
	sent:         int, // of `out`
	may_read:     bool, // there could be something. The system says so once, and then again only after it said no
	may_write:    bool,
	is_at_end:    bool, // the socket has nothing more
	has_finished: bool, // it said all it wanted to
	is_last:      bool, // nothing more is coming for it: once `out` is empty it is told so
	is_told:      bool,
	is_deaf:      bool, // writing to it failed
	has_spoken:   bool, // something of Ice's own greeting is on its way there, so there is no way back
}

Relay_Conn :: struct {
	using asked:  Relayed, // its texts and lists are copies
	relay:        ^Relay,
	number:       u64,
	stage:        Stage,
	is_reached:   bool,
	place:        int, // of the address that is tried: 0 is `server`, then `others`
	app, far:     Side,
	held:         [dynamic]u8, // what the app said before it was decided what to do with it
	name:         string, // who the server has to be, owned
	key:          string, // of app and name, owned
	hello:        ^Hello,
	reader:       ^Traffic_Reader,
	is_read, is_decrypted: bool,
	breaks_off:   bool, // once everything is delivered, it ends as a broken connection
	is_done:      bool,
	wants_turn:   bool,

	// What OpenSSL found in the app's greeting, written in its callback.
	greeted:      bool,
	sni:          [256]u8,
	sni_length:   int,
	offers_any, offers_h2, offers_http1: bool,
	speaks_h2, speaks_http1: bool, // what the server chose, at most one

	kept:         int,
	open:         [dynamic]u64, // exchanges without an answer yet
	has_asked:    bool,
	out_new, inn_new: u64,
	told_at, moved_at, deadline: f64, // deadline 0: none
}

// ── From any thread ──

// `anchor` is a certificate to believe instead of the system's, for the tests. nil and a `problem` when it can't be done.
relay_open :: proc(authority: Authority, limits := RELAY_LIMITS, anchor: []u8 = nil) -> (relay: ^Relay, problem: string) {
	t := tls_load()
	if t == nil do return nil, TLS_MISSING
	r := new(Relay)
	r.allocator, r.tls, r.limits, r.started = context.allocator, t, limits, time.tick_now()
	defer if relay == nil do relay_free(r)
	ok: bool
	if r.signer, ok = authority_signer(authority); !ok do return nil, "The key of Ice’s certificate is damaged."
	key := authority_leaf_key(&r.signer, context.temp_allocator)
	r.root, r.leaf_key = tls_certificate(t, authority.certificate), tls_key(t, key)
	r.to_servers, r.to_apps = t.SSL_CTX_new(t.TLS_method()), t.SSL_CTX_new(t.TLS_method())
	if r.root == nil || r.leaf_key == nil || r.to_servers == nil || r.to_apps == nil do return nil, "OpenSSL can’t use Ice’s certificate."

	for ctx in ([?]rawptr{r.to_servers, r.to_apps}) {
		// A server that can't do better than TLS 1.1 is left to the app, which knows whether it wants that.
		if t.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil) != 1 do return nil, "OpenSSL doesn’t speak TLS 1.2 here."
		t.SSL_CTX_ctrl(ctx, SSL_CTRL_MODE, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS, nil)
		t.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SESS_CACHE_MODE, 0, nil)
		t.SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION)
	}
	t.SSL_CTX_set_num_tickets(r.to_apps, 0)
	t.SSL_CTX_set_client_hello_cb(r.to_apps, app_greets, nil)
	t.SSL_CTX_set_alpn_select_cb(r.to_apps, app_offers, nil)
	t.SSL_CTX_set_client_cert_cb(r.to_servers, server_asks_who)
	r.asks_system = TLS_ASKS_SYSTEM && anchor == nil
	if !r.asks_system {
		if anchor == nil {
			if !tls_trust_system(t, r.to_servers) do return nil, "OpenSSL doesn’t find the certificates this computer trusts."
		} else {
			certificate := tls_certificate(t, anchor)
			defer if certificate != nil do t.X509_free(certificate)
			if certificate == nil || t.X509_STORE_add_cert(t.SSL_CTX_get_cert_store(r.to_servers), certificate) != 1 do return nil, "OpenSSL can’t read the certificate to believe."
		}
		t.X509_VERIFY_PARAM_set_flags(t.SSL_CTX_get0_param(r.to_servers), X509_V_FLAG_PARTIAL_CHAIN)
		t.SSL_CTX_set_verify(r.to_servers, SSL_VERIFY_PEER, nil)
	}
	if r.waker, ok = waker_make(); !ok do return nil, "This system gives Ice no more connections."
	r.scratch = make([]u8, HELD_MAX)
	sockets_allow(2 * RELAY_MAX + 256)
	r.thread = thread.create_and_start_with_poly_data(r, relay_run)
	if r.thread == nil do return nil, "This system gives Ice no more threads."
	return r, ""
}

// Ends every connection that is still open, and tells so. Not from `tells`.
relay_close :: proc(r: ^Relay) {
	if r == nil do return
	sync.atomic_store(&r.is_over, true)
	waker_ring(r.waker)
	thread.join(r.thread)
	thread.destroy(r.thread)
	sync.wait_group_wait(&r.judges)
	relay_free(r)
}

@(private = "file")
relay_free :: proc(r: ^Relay) {
	context.allocator = r.allocator
	t := r.tls
	// One that was taken just before the end.
	for c in r.arrivals { c.app = {socket = c.client, is_open = true}; conn_end(c, true); conn_free(c) }
	for name, leaf in r.leaves { delete(name); t.X509_free(leaf.certificate) }
	delete(r.leaves)
	for key in r.refused do delete(key)
	delete(r.refused)
	for v in r.verdicts do delete(v.why)
	delete(r.verdicts)
	delete(r.arrivals)
	delete(r.conns)
	delete(r.scratch)
	if r.root != nil do t.X509_free(r.root)
	if r.leaf_key != nil do t.EVP_PKEY_free(r.leaf_key)
	if r.to_servers != nil do t.SSL_CTX_free(r.to_servers)
	if r.to_apps != nil do t.SSL_CTX_free(r.to_apps)
	if r.waker != {} do waker_free(r.waker)
	authority_signer_clear(&r.signer)
	free(r)
}

// Copies what it needs, and doesn't wait. Not while `relay_close` runs.
relay_take :: proc(r: ^Relay, relayed: Relayed) {
	context.allocator = r.allocator
	is_full: bool
	{
		sync.guard(&r.mutex)
		is_full = r.count >= RELAY_MAX
		if !is_full do r.count += 1
	}
	if is_full {
		socket_break_off(relayed.client)
		relayed.tells(relayed.data, Flow_Unread{relayed.flow, strings.clone("Ice already reads as many connections as it can, so it refused this one.")})
		relayed.tells(relayed.data, Flow_Closed{relayed.flow, now_moment()})
		return
	}
	c := new(Relay_Conn)
	c.asked, c.relay = relayed, r
	c.host, c.opens, c.refuses = strings.clone(relayed.host), strings.clone(relayed.opens), strings.clone(relayed.refuses)
	c.others = make([]net.Endpoint, len(relayed.others))
	copy(c.others, relayed.others)
	c.first = nil
	append(&c.held, ..relayed.first)
	if relayed.program != nil do c.program = new_clone(Program{path = strings.clone(relayed.program.path), bundle_id = strings.clone(relayed.program.bundle_id)})
	{
		sync.guard(&r.mutex)
		append(&r.arrivals, c)
	}
	waker_ring(r.waker)
}

// ── The thread ──

@(private = "file")
relay_run :: proc(r: ^Relay) {
	context.allocator = r.allocator
	waits: [dynamic]Socket_Wait
	defer delete(waits)
	defer r.tls.OPENSSL_thread_stop()
	for {
		free_all(context.temp_allocator)
		r.now = time.duration_seconds(time.tick_since(r.started))
		is_over := sync.atomic_load(&r.is_over)
		relay_receive(r)
		if is_over {
			for c in r.conns { conn_end(c, true); conn_free(c) }
			clear(&r.conns)
			return
		}
		for c in r.conns {
			if c.deadline > 0 && r.now >= c.deadline do conn_is_late(c)
			if c.wants_turn && !c.is_done do conn_turn(c)
			if !c.is_done && r.now - c.told_at >= TELL_EVERY do conn_tell_amounts(c)
		}
		for i := 0; i < len(r.conns); {
			if c := r.conns[i]; c.is_done { conn_free(c); unordered_remove(&r.conns, i) } else do i += 1
		}

		clear(&waits)
		append(&waits, Socket_Wait{waker_socket(r.waker), true, false})
		next := f64(-1)
		for c in r.conns {
			for side in ([2]^Side{&c.app, &c.far}) do append(&waits, side_wish(c, side))
			due := c.deadline
			if c.out_new + c.inn_new > 0 && (due == 0 || c.told_at + TELL_EVERY < due) do due = c.told_at + TELL_EVERY
			if c.wants_turn do due = r.now
			if due > 0 && (next < 0 || due < next) do next = due
		}
		// A socket that nobody has a wish for would only report its end, again and again. So it isn't asked.
		asked := make([dynamic]Socket_Wait, context.temp_allocator)
		for w in waits do if w.reads || w.writes do append(&asked, w)
		milliseconds := next < 0 ? -1 : int(clamp((next - r.now) * 1_000 + 1, 0, 60_000))
		if next >= 0 && next <= r.now do milliseconds = 0
		sockets_wait(asked[:], milliseconds)

		if asked[0].reads do waker_hush(r.waker)
		at := 1
		for c, i in r.conns do for side, k in ([2]^Side{&c.app, &c.far}) {
			w := waits[1 + 2 * i + k]
			if !w.reads && !w.writes do continue
			got := asked[at]
			at += 1
			if got.reads do side.may_read, c.wants_turn = true, true
			if got.writes do side.may_write, c.wants_turn = true, true
		}
	}
}

@(private = "file")
relay_receive :: proc(r: ^Relay) {
	arrivals: [dynamic]^Relay_Conn
	verdicts: [dynamic]Verdict
	{
		sync.guard(&r.mutex)
		arrivals, r.arrivals = r.arrivals, {}
		verdicts, r.verdicts = r.verdicts, {}
	}
	defer delete(arrivals)
	defer delete(verdicts)
	for c in arrivals {
		append(&r.conns, c)
		conn_begin(c)
	}
	for v in verdicts {
		r.judging -= 1
		for c in r.conns do if c.stage == .Judging && !c.is_done {
			if c.number == v.number do conn_is_judged(c, v.is_trusted, v.why)
			else if c.number == 0 do conn_judge(c) // there was no judge left for it
		}
		delete(v.why)
	}
}

// ── One connection ──

@(private = "file")
conn_begin :: proc(c: ^Relay_Conn) {
	c.app.socket, c.app.is_open, c.app.may_read, c.app.may_write = c.client, true, true, true
	_ = net.set_blocking(c.client, false)
	_ = net.set_option(c.client, .TCP_Nodelay, true)
	_ = net.set_option(c.client, .Keep_Alive, true)
	c.told_at, c.moved_at, c.wants_turn = c.relay.now, c.relay.now, true
	if c.passes {
		c.stage = .Moving
		conn_note(c, c.held[:], true)
		append(&c.far.out, ..c.held[:])
	}
	conn_reach(c)
}

@(private = "file")
conn_free :: proc(c: ^Relay_Conn) {
	r := c.relay
	if c.reader != nil do traffic_reader_free(c.reader)
	hello_free(c.hello)
	if c.program != nil do program_free(c.program)
	delete(c.host); delete(c.opens); delete(c.refuses); delete(c.name); delete(c.key)
	delete(c.others); delete(c.held); delete(c.open); delete(c.app.out); delete(c.far.out)
	free(c)
	sync.guard(&r.mutex)
	r.count -= 1
}

@(private = "file")
conn_deadline :: proc(c: ^Relay_Conn, seconds: f64) { c.deadline = seconds > 0 ? c.relay.now + seconds : 0 }

// Connects to the address whose turn it is. Looking the name up again could lead somewhere else.
@(private = "file")
conn_reach :: proc(c: ^Relay_Conn) {
	r := c.relay
	for {
		to := c.place == 0 ? c.server : c.others[c.place - 1]
		has_more := c.place < len(c.others)
		side_close(r, &c.far, false)
		socket, err := net.create_socket(net.family_from_endpoint(to), .TCP)
		if err == nil {
			c.far.socket, c.far.is_open = socket.(net.TCP_Socket), true
			socket_keep_to_ice(c.far.socket)
			_ = net.set_blocking(c.far.socket, false)
			_ = net.set_option(c.far.socket, .TCP_Nodelay, true)
			_ = net.set_option(c.far.socket, .Keep_Alive, true)
			if c.marks != nil do c.marks(c.data, c.far.socket)
			conn_deadline(c, has_more ? r.limits.connect : r.limits.handshake)
			switch socket_connect(c.far.socket, to) {
			case .Done: conn_is_reached(c); return
			case .Waits: return
			case .Failed:
			}
		}
		if !has_more { conn_refuse(c); return }
		c.place += 1
	}
}

@(private = "file")
conn_is_reached :: proc(c: ^Relay_Conn) {
	r := c.relay
	c.is_reached = true
	c.far.may_read, c.far.may_write, c.wants_turn = true, true, true
	// The bytes leave through Ice's own socket, so that is the one to name.
	if place, err := net.bound_endpoint(c.far.socket); err == nil do conn_tell(c, Flow_Placed{id = c.flow, local = address_of_net(place.address), local_port = u16(place.port)})
	append(&c.app.out, c.opens)
	delete(c.opens)
	c.opens = ""
	switch c.stage {
	case .Greeting: conn_deadline(c, r.limits.opening)
	case .Moving: conn_deadline(c, 0)
	case .Meeting, .Judging, .Answering: conn_deadline(c, r.limits.handshake)
	}
}

// The server can't be reached. The app is better off knowing now.
@(private = "file")
conn_refuse :: proc(c: ^Relay_Conn) {
	if c.refuses != "" do _, _ = net.send_tcp(c.app.socket, transmute([]u8)c.refuses)
	conn_end(c, c.refuses == "")
}

@(private = "file")
conn_is_late :: proc(c: ^Relay_Conn) {
	r := c.relay
	c.deadline = 0
	switch {
	case !c.is_reached:
		if c.place >= len(c.others) { conn_refuse(c); return }
		c.place += 1
		conn_reach(c)
	case c.stage == .Greeting: conn_pass(c) // the server speaks first
	case c.stage != .Moving: conn_end(c, true)
	case:
		// The side that goes on may take its time, but one that never says anything again would stay here for good.
		patience := conn_is_answered(c) ? r.limits.answered : r.limits.last_words
		if left := c.moved_at + patience - r.now; left > 0 do conn_deadline(c, left)
		else do conn_end(c, c.breaks_off)
	}
}

@(private = "file")
conn_turn :: proc(c: ^Relay_Conn) {
	c.wants_turn = false
	if !c.is_reached && c.far.is_open && c.far.may_write {
		if socket_is_fine(c.far.socket) do conn_is_reached(c)
		else if c.place < len(c.others) { c.place += 1; conn_reach(c) }
		else { conn_refuse(c); return }
	}
	// Each of these goes on to the next stage by itself, and none goes back more than once.
	for !c.is_done {
		stage := c.stage
		switch stage {
		case .Greeting: conn_hear(c)
		case .Meeting: conn_meet(c)
		case .Judging:
		case .Answering: conn_answer(c)
		case .Moving: conn_move(c)
		}
		if c.stage == stage do break
	}
	if !c.is_done && c.stage != .Moving do conn_flush(c)
}

// Writes what waits. A side that can't be written to any more is marked.
@(private = "file")
conn_flush :: proc(c: ^Relay_Conn) {
	side_flush(&c.app)
	if c.is_reached do side_flush(&c.far)
}

// `is_broken`: the app sees a connection that broke off, and not one that ended as it should.
@(private = "file")
conn_end :: proc(c: ^Relay_Conn, is_broken: bool) {
	if c.is_done do return
	c.is_done = true
	side_close(c.relay, &c.app, is_broken)
	side_close(c.relay, &c.far, is_broken)
	if c.is_read {
		exchanges := make([dynamic]Exchange, context.temp_allocator)
		traffic_reader_finish(c.reader, now_moment(), &exchanges)
		for x in exchanges do conn_tell(c, Flow_Read{c.flow, x})
	}
	conn_tell_amounts(c)
	conn_tell(c, Flow_Closed{c.flow, now_moment()})
}

// ── What the app wants ──

// Reads until the greeting is whole, while the server is being reached. Nothing of it is lost: if Ice doesn't read along, the
// server gets every byte as it came.
@(private = "file")
conn_hear :: proc(c: ^Relay_Conn) {
	r, t := c.relay, c.relay.tls
	given := 0
	for {
		if len(c.held) > given {
			if c.held[0] != 22 { conn_pass(c); return } // no TLS
			if c.app.tls.ssl == nil {
				ok: bool
				if c.app.tls, ok = tls_end_make(t, r.to_apps, true, c); !ok { conn_pass(c); return }
			}
			if !tls_end_give(t, c.app.tls, c.held[given:]) { conn_pass(c); return }
			given = len(c.held)
			t.ERR_clear_error()
			result := t.SSL_do_handshake(c.app.tls.ssl)
			error := t.SSL_get_error(c.app.tls.ssl, result)
			if error == SSL_ERROR_WANT_CLIENT_HELLO_CB { conn_decide(c); return }
			if error != SSL_ERROR_WANT_READ || given >= GREETING_MAX { conn_pass(c, "Its greeting isn’t one that Ice understands, so it passes unread."); return }
		}
		given = len(c.held)
		if !c.app.may_read || c.opens != "" do return
		n, step := side_receive(&c.app, r.scratch[:GREETING_MAX - min(len(c.held), GREETING_MAX - 1)])
		switch step {
		case .Waits: return
		case .Failed: conn_end(c, true); return
		case .Done:
			if n == 0 {
				// It has already finished. Whatever it said goes to the server all the same.
				if len(c.held) == 0 do conn_end(c, false)
				else do conn_pass(c)
				return
			}
			append(&c.held, ..r.scratch[:n])
		}
	}
}

// OpenSSL has the whole greeting, and stopped there to be told what to do.
@(private = "file")
app_greets :: proc "c" (ssl: rawptr, alert: ^ffi.int, data: rawptr) -> ffi.int {
	conn := cast(^Relay_Conn)tls_loaded.SSL_get_ex_data(ssl, 0)
	if conn.greeted do return SSL_CLIENT_HELLO_SUCCESS
	conn.greeted = true
	get :: proc "contextless" (ssl: rawptr, kind: ffi.uint) -> []u8 {
		at: [^]u8
		size: ffi.size_t
		if tls_loaded.SSL_client_hello_get0_ext(ssl, kind, &at, &size) != 1 do return nil
		return at[:size]
	}
	// server_name: the length of a list, a kind (0: host), the length of the name.
	if names := get(ssl, 0); len(names) > 5 && names[2] == 0 {
		if n := int(names[3]) << 8 | int(names[4]); n > 0 && n < len(conn.sni) && n + 5 <= len(names) {
			copy(conn.sni[:], names[5:][:n])
			conn.sni_length = n
		}
	}
	// ALPN: the length of a list, then each name with its length.
	if list := get(ssl, 16); len(list) > 2 do for rest := list[2:]; len(rest) > 1; {
		n := int(rest[0])
		if n + 1 > len(rest) do break
		conn.offers_any = true
		switch string(rest[1:][:n]) {
		case "h2": conn.offers_h2 = true
		case "http/1.1": conn.offers_http1 = true
		}
		rest = rest[n + 1:]
	}
	return SSL_CLIENT_HELLO_RETRY
}

// A name as certificates have it: lower case, and only what a name can have. "" when it isn't one.
tls_name_of :: proc(raw: string, allocator := context.temp_allocator) -> string {
	raw := strings.trim_suffix(raw, ".")
	if len(raw) == 0 || len(raw) > 253 do return ""
	name := strings.to_lower(raw, allocator)
	for b in transmute([]u8)name do switch b {
	case 'a' ..= 'z', '0' ..= '9', '-', '_', '.':
	case:
		if _, is_address := address_parse(name); is_address do return name
		return ""
	}
	return name
}

@(private = "file")
conn_decide :: proc(c: ^Relay_Conn) {
	r, t := c.relay, c.relay.tls
	c.hello, _ = tls_hello_parse(c.held[:])
	sni := tls_name_of(string(c.sni[:c.sni_length]))
	if c.hello == nil do c.hello = new_clone(Hello{name = strings.clone(sni)})
	conn_tell(c, Flow_Greeted{c.flow, now_moment(), hello_clone(c.hello)})
	name := sni != "" ? sni : c.host != "" ? tls_name_of(c.host) : address_text(address_of_net(c.server.address))
	is_wanted := c.program == nil ? !is_site_in(name, c.policy.except) : reading_wants(c.policy^, c.program, name, u16(c.server.port))
	switch {
	case c.sni_length > 0 && sni == "" || name == "": conn_pass(c, "The name it asks for isn’t one that Ice understands, so it passes unread."); return
	case is_site_in(name, c.policy.except): conn_pass(c, "It is on the list of sites that Ice never reads."); return
	case !is_wanted: conn_pass(c); return // the same address belongs to more than one site, and this one wasn't asked for
	case c.offers_any && !c.offers_h2 && !c.offers_http1: conn_pass(c, "It speaks something other than HTTP, so it passes unread."); return
	}
	c.name = strings.clone(name)
	c.key = c.program == nil ? strings.clone(name) : strings.concatenate({c.program.bundle_id, "|", c.program.path, "|", name})
	if known, is_known := r.refused[c.key]; is_known {
		if r.now < known.until { conn_pass(c, known.why); return }
		old, _ := delete_key(&r.refused, c.key)
		delete(old)
	}

	leaf := leaf_for(r, name)
	if leaf == nil || t.SSL_use_certificate(c.app.tls.ssl, leaf) != 1 || t.SSL_use_PrivateKey(c.app.tls.ssl, r.leaf_key) != 1 {
		conn_pass(c, "Ice couldn’t make a certificate for it, so it passes unread.")
		return
	}
	// With the authority's own behind it. Programs that look elsewhere for whom to believe trust it only when they are shown it.
	t.SSL_ctrl(c.app.tls.ssl, SSL_CTRL_CHAIN_CERT, 1, r.root)

	ok: bool
	if c.far.tls, ok = tls_end_make(t, r.to_servers, false, c); !ok { conn_pass(c, "OpenSSL has no room for it, so it passes unread."); return }
	server := c.far.tls.ssl
	text := strings.clone_to_cstring(name, context.temp_allocator)
	// The server has to prove this name, whatever address it has. An address in its place is no name to ask for.
	is_set: bool
	if _, is_address := address_parse(name); is_address {
		is_set = t.X509_VERIFY_PARAM_set1_ip_asc(t.SSL_get0_param(server), text) == 1
	} else {
		t.SSL_set_hostflags(server, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS)
		is_set = t.SSL_ctrl(server, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, rawptr(text)) == 1 && t.SSL_set1_host(server, text) == 1
	}
	// The app and the server have to agree on a protocol. So the server is asked for what the app offered, before the app gets
	// an answer.
	offer := make([dynamic]u8, context.temp_allocator)
	if c.offers_h2 do append(&offer, "\x02h2")
	if c.offers_http1 do append(&offer, "\x08http/1.1")
	if len(offer) > 0 do is_set &&= t.SSL_set_alpn_protos(server, raw_data(offer), ffi.uint(len(offer))) == 0
	// Without the name it would believe anybody, so then it isn't tried.
	if !is_set { conn_pass(c, "OpenSSL can’t check who this server is, so it passes unread."); return }
	c.stage = .Meeting
	if c.is_reached do conn_deadline(c, r.limits.handshake)
}

@(private = "file")
leaf_for :: proc(r: ^Relay, name: string) -> rawptr {
	@(static) turn: u64 // only the order counts
	used := sync.atomic_add(&turn, 1)
	now := now_moment()
	if leaf, is_known := &r.leaves[name]; is_known {
		// This runs for weeks. A certificate is replaced long before it expires, and also when the clock was set back.
		if now >= leaf.made_at && now - leaf.made_at < LEAF_LIFETIME / 2 {
			leaf.used = used
			return leaf.certificate
		}
		r.tls.X509_free(leaf.certificate)
		old, _ := delete_key(&r.leaves, name)
		delete(old)
	}
	if len(r.leaves) >= LEAVES_MAX {
		oldest: string
		at := max(u64)
		for key, leaf in r.leaves do if leaf.used < at do oldest, at = key, leaf.used
		r.tls.X509_free(r.leaves[oldest].certificate)
		old, _ := delete_key(&r.leaves, oldest)
		delete(old)
	}
	der := authority_leaf(&r.signer, name, now, context.temp_allocator)
	if der == nil do return nil
	certificate := tls_certificate(r.tls, der)
	if certificate != nil do r.leaves[strings.clone(name)] = {certificate, now, used}
	return certificate
}

// ── Without looking inside ──

// The bytes go on as they came. `why` says what kept Ice from reading, when the reader asked for it. A connection without
// encryption can be read all the same.
@(private = "file")
conn_pass :: proc(c: ^Relay_Conn, why := "") {
	r := c.relay
	is_encrypted := c.app.tls.ssl != nil
	tls_end_free(r.tls, &c.app.tls)
	tls_end_free(r.tls, &c.far.tls)
	if why != "" do conn_tell(c, Flow_Unread{c.flow, strings.clone(why)})
	if !is_encrypted && c.policy != nil && c.policy.reads_plain && why == "" {
		name := c.host != "" ? c.host : plain_host(c.held[:])
		is_wanted := !is_site_in(name, c.policy.except)
		if c.host == "" && c.program != nil && name != "" do is_wanted = reading_wants(c.policy^, c.program, name, u16(c.server.port))
		if is_wanted do c.is_read, c.reader = true, traffic_reader_make(name != "" ? name : address_text(address_of_net(c.server.address)), false)
	}
	c.stage, c.is_decrypted = .Moving, false
	if len(c.held) > 0 {
		conn_note(c, c.held[:], true)
		append(&c.far.out, ..c.held[:])
		delete(c.held)
		c.held = {}
	}
	c.wants_turn = true
	conn_deadline(c, c.is_reached ? 0 : r.limits.handshake)
}

// The server can't be spoken to as Ice, and the app has heard nothing yet. So the app gets a connection of its own, over a new
// socket, as if Ice weren't there. The next one doesn't have to go through this.
@(private = "file")
conn_step_aside :: proc(c: ^Relay_Conn, why: string) {
	if c.app.has_spoken { conn_end(c, true); return }
	relay_remember(c, why)
	c.is_reached = false
	clear(&c.far.out) // what is in there was for the other socket
	c.far.sent = 0
	conn_pass(c, why)
	conn_reach(c)
}

@(private = "file")
relay_remember :: proc(c: ^Relay_Conn, why: string) {
	r := c.relay
	if _, is_known := r.refused[c.key]; !is_known && len(r.refused) >= REFUSED_MAX {
		oldest: string
		at := max(f64)
		for key, known in r.refused do if known.until < at do oldest, at = key, known.until
		old, _ := delete_key(&r.refused, oldest)
		delete(old)
	}
	entry := Refused{r.now + r.limits.forgives, why}
	if _, is_known := r.refused[c.key]; is_known do r.refused[c.key] = entry
	else do r.refused[strings.clone(c.key)] = entry
}

// The Host of a request, as far as the first piece shows it. "" when it has none.
@(private = "file")
plain_host :: proc(held: []u8) -> string {
	rest := string(held[:min(len(held), 16 * 1024)])
	for line in strings.split_lines_iterator(&rest) {
		if line == "" do break
		if len(line) < 6 || !strings.equal_fold(line[:5], "host:") do continue
		host := strings.trim_space(line[5:])
		if at := strings.last_index_byte(host, ':'); at > 0 && !strings.has_suffix(host, "]") do host = host[:at]
		return tls_name_of(strings.trim(host, "[]"))
	}
	return ""
}

// ── With a certificate of Ice's own ──

// Goes on with a handshake as far as the bytes reach.
@(private = "file")
Handshake :: enum u8 { Done, Waits, Asks_Who, Failed }

@(private = "file")
side_greet :: proc(r: ^Relay, side: ^Side) -> Handshake {
	t := r.tls
	for {
		t.ERR_clear_error()
		result := t.SSL_do_handshake(side.tls.ssl)
		if result == 1 do return .Done
		switch t.SSL_get_error(side.tls.ssl, result) {
		case SSL_ERROR_WANT_READ:
		case SSL_ERROR_WANT_X509_LOOKUP: return .Asks_Who
		case: return .Failed
		}
		if tls_end_take(t, side.tls, &side.out) > 0 do side.has_spoken = true
		side_flush(side)
		if side.is_deaf || side.is_at_end do return .Failed
		n, step := side_receive(side, r.scratch)
		switch step {
		case .Waits: return .Waits
		case .Failed: return .Failed
		case .Done:
			// OpenSSL gets to see the end, and then says itself what that means.
			if n == 0 do tls_end_is_over(t, side.tls)
			else if !tls_end_give(t, side.tls, r.scratch[:n]) do return .Failed
		}
	}
}

// The server asks for a certificate that only the app can have.
@(private = "file")
server_asks_who :: proc "c" (ssl: rawptr, certificate, key: ^rawptr) -> ffi.int { return -1 }

@(private = "file")
conn_meet :: proc(c: ^Relay_Conn) {
	if !c.is_reached do return
	r, t := c.relay, c.relay.tls
	switch side_greet(r, &c.far) {
	case .Waits: return
	case .Asks_Who:
		conn_step_aside(c, "The server asks for a certificate that only the app has, so it passes unread.")
		return
	case .Failed:
		if error := t.SSL_get_verify_result(c.far.tls.ssl); error != 0 {
			conn_is_judged(c, false, string(t.X509_verify_cert_error_string(error)))
			return
		}
		conn_step_aside(c, "Ice and the server couldn’t agree on an encryption, so it passes unread.")
		return
	case .Done:
	}
	c.stage = .Judging
	if r.asks_system do conn_judge(c)
	else do conn_is_judged(c, true, "")
}

@(private = "file")
Judgement :: struct { relay: ^Relay, number: u64, chain: [][]u8, name: string }

// Only the system knows whom it trusts, and it may take its time. So it is asked on another thread. Until it has answered, the
// server gets nothing, not even the end of the handshake.
@(private = "file")
conn_judge :: proc(c: ^Relay_Conn) {
	r := c.relay
	c.number = 0
	if r.judging >= JUDGES_MAX do return // the next verdict comes back here
	r.last_number += 1
	c.number = r.last_number
	shown := tls_end_chain(r.tls, c.far.tls)
	j := new_clone(Judgement{relay = r, number = c.number, chain = make([][]u8, len(shown)), name = strings.clone(c.name)})
	for der, i in shown {
		j.chain[i] = make([]u8, len(der))
		copy(j.chain[i], der)
	}
	r.judging += 1
	sync.wait_group_add(&r.judges, 1)
	run :: proc(j: ^Judgement) {
		r := j.relay
		context.allocator = r.allocator
		is_trusted, why := trust_judge(j.chain, j.name)
		v := Verdict{j.number, is_trusted, strings.clone(why)}
		{
			sync.guard(&r.mutex)
			append(&r.verdicts, v)
		}
		waker_ring(r.waker)
		for der in j.chain do delete(der)
		delete(j.chain)
		delete(j.name)
		free(j)
		sync.wait_group_done(&r.judges)
	}
	if thread.create_and_start_with_poly_data(j, run, self_cleanup = true) == nil do run(j)
}

@(private = "file")
conn_is_judged :: proc(c: ^Relay_Conn, is_trusted: bool, why: string) {
	r, t := c.relay, c.relay.tls
	if !is_trusted {
		conn_tell(c, Flow_Unread{c.flow, fmt.aprintf("The server couldn’t prove that it is %s, so Ice sent it nothing. The reason: %s.", c.name, strings.trim_suffix(visible(why, 300), "."))})
		conn_end(c, true)
		return
	}
	// Tells what the server showed, and which protocol it chose.
	chosen: [^]u8
	length: ffi.uint
	t.SSL_get0_alpn_selected(c.far.tls.ssl, &chosen, &length)
	agreed := string(chosen[:length])
	c.speaks_h2, c.speaks_http1 = agreed == "h2", agreed == "http/1.1"
	if chain := tls_end_chain(t, c.far.tls); len(chain) > 0 && c.hello.certificate == nil {
		c.hello.certificate = certificate_info(chain[0], now_moment())
		conn_tell(c, Flow_Greeted{c.flow, now_moment(), hello_clone(c.hello)})
	}
	tls_end_take(t, c.far.tls, &c.far.out)
	c.stage, c.wants_turn = .Answering, true
	conn_deadline(c, r.limits.handshake)
}

// The app gets the protocol that the server chose, and none when it chose none.
@(private = "file")
app_offers :: proc "c" (ssl: rawptr, out: ^[^]u8, length: ^u8, offered: [^]u8, offered_length: ffi.uint, data: rawptr) -> ffi.int {
	conn := cast(^Relay_Conn)tls_loaded.SSL_get_ex_data(ssl, 0)
	wanted := conn.speaks_h2 ? "h2" : conn.speaks_http1 ? "http/1.1" : ""
	for rest := offered[:offered_length]; len(rest) > 0 && wanted != ""; {
		n := int(rest[0])
		if n + 1 > len(rest) do break
		if string(rest[1:][:n]) == wanted {
			out^, length^ = raw_data(rest[1:]), u8(n)
			return SSL_TLSEXT_ERR_OK
		}
		rest = rest[n + 1:]
	}
	return SSL_TLSEXT_ERR_NOACK
}

@(private = "file")
conn_answer :: proc(c: ^Relay_Conn) {
	r, t := c.relay, c.relay.tls
	switch side_greet(r, &c.app) {
	case .Waits: return
	case .Asks_Who: conn_end(c, true); return
	case .Failed:
		if !c.app.has_spoken && !c.app.is_at_end {
			// It couldn't even begin, and the app hasn't heard about it.
			conn_step_aside(c, "The app and Ice couldn’t agree on an encryption, so it passes unread.")
			return
		}
		// Most apps that only believe one certificate say no here, or just leave. What was said can't be taken back, but the next
		// connection goes through untouched.
		relay_remember(c, "This app doesn’t accept Ice’s certificate for this site, so it passes unread for now.")
		conn_tell(c, Flow_Unread{c.flow, strings.clone("The app didn’t accept Ice’s certificate, so this connection ended. For a while, Ice won’t read this app and this site.")})
		tls_end_take(t, c.app.tls, &c.app.out)
		conn_flush(c)
		conn_end(c, false)
		return
	case .Done:
	}
	tls_end_take(t, c.app.tls, &c.app.out)
	delete(c.held)
	c.held = {}
	c.is_read, c.is_decrypted = true, true
	c.reader = traffic_reader_make(c.name, true)
	if c.speaks_h2 do traffic_reader_expect_http2(c.reader)
	c.stage, c.moved_at = .Moving, r.now
	conn_deadline(c, 0)
}

// ── Moving bytes ──

@(private = "file")
conn_move :: proc(c: ^Relay_Conn) {
	if !c.is_reached do return
	left := TURN_MAX
	for left > 0 && !c.is_done {
		// First what waits already: otherwise there may be no room, and nobody would come back once there is.
		conn_flush(c)
		n := conn_carry(c, &c.app, &c.far, true) + conn_carry(c, &c.far, &c.app, false)
		if c.is_done do return
		conn_flush(c)
		if n == 0 do break
		left -= n
	}
	if c.is_done do return
	if left <= 0 do c.wants_turn = true // it isn't through, but others wait
	// Without the app, nobody is there to hear the rest. Without the server's ear, its last words still count.
	if c.app.is_deaf { conn_end(c, true); return }
	if c.far.is_deaf && !c.app.has_finished do conn_has_finished(c, &c.app, &c.far, true)
	if c.breaks_off && len(c.app.out) == 0 { conn_end(c, true); return }
	if c.app.has_finished && c.far.has_finished && len(c.app.out) == 0 && (len(c.far.out) == 0 || c.far.is_deaf) do conn_end(c, false)
}

// From one side to the other, for as long as there is something and room for it.
@(private = "file")
conn_carry :: proc(c: ^Relay_Conn, from, to: ^Side, is_sent: bool) -> (count: int) {
	r, t := c.relay, c.relay.tls
	for !from.has_finished && !c.is_done && len(to.out) - to.sent < HELD_MAX && count < TURN_MAX / 2 {
		if from.tls.ssl == nil {
			n, step := side_receive(from, r.scratch)
			switch step {
			case .Waits: return
			case .Failed: conn_is_broken(c, from, to); return
			case .Done:
				if n == 0 { conn_has_finished(c, from, to, false); return }
				if is_sent && !request_takes(&c.rest, r.scratch[:n]) { conn_end(c, true); return }
				conn_note(c, r.scratch[:n], is_sent)
				if !to.is_deaf do append(&to.out, ..r.scratch[:n])
				count += n
			}
			continue
		}
		piece: [16 * 1024]u8 = ---
		t.ERR_clear_error()
		n := t.SSL_read(from.tls.ssl, raw_data(piece[:]), len(piece))
		if n > 0 {
			conn_note(c, piece[:n], is_sent)
			count += int(n)
			if to.is_deaf do continue
			t.ERR_clear_error()
			// It writes to memory, so it always takes everything.
			if t.SSL_write(to.tls.ssl, raw_data(piece[:]), n) != n { conn_end(c, true); return }
			tls_end_take(t, to.tls, &to.out)
			continue
		}
		error := t.SSL_get_error(from.tls.ssl, n)
		tls_end_take(t, from.tls, &from.out) // it may have had to answer something
		switch {
		case error == SSL_ERROR_ZERO_RETURN: conn_has_finished(c, from, to, false); return
		case error != SSL_ERROR_WANT_READ:
			// The end came without a goodbye. That can be somebody who cut the rest off, so the other side doesn't get one either.
			if from.is_at_end do conn_has_finished(c, from, to, true)
			else do conn_is_broken(c, from, to)
			return
		}
		got, step := side_receive(from, r.scratch)
		switch step {
		case .Waits: return
		case .Failed: conn_is_broken(c, from, to); return
		case .Done:
			if got == 0 do tls_end_is_over(t, from.tls)
			else if !tls_end_give(t, from.tls, r.scratch[:got]) { conn_end(c, true); return }
			count += 1 // something moved, even if it was only a part of a record
		}
	}
	return
}

@(private = "file")
conn_has_finished :: proc(c: ^Relay_Conn, from, to: ^Side, was_cut: bool) {
	from.has_finished, to.is_last = true, true
	if to.tls.ssl != nil && !was_cut && !to.is_deaf {
		c.relay.tls.ERR_clear_error()
		c.relay.tls.SSL_shutdown(to.tls.ssl)
		tls_end_take(c.relay.tls, to.tls, &to.out)
	}
	c.moved_at, c.wants_turn = c.relay.now, true
	conn_deadline(c, conn_is_answered(c) ? c.relay.limits.answered : c.relay.limits.last_words)
}

// The connection to this side broke. What it said before still goes to the other one, and then that breaks too.
@(private = "file")
conn_is_broken :: proc(c: ^Relay_Conn, from, to: ^Side) {
	if from == &c.app { conn_end(c, true); return }
	// Without encryption, the end of a connection that the app has finished can look like a failure.
	if c.app.has_finished && !c.is_decrypted { conn_has_finished(c, from, to, false); return }
	from.has_finished, c.breaks_off = true, true
	conn_deadline(c, c.relay.limits.last_words)
}

// An app that has closed the connection looks the same as one that only has nothing more to say. The difference matters while
// an answer is on its way: `true` only when it has all of them, as far as Ice could read.
@(private = "file")
conn_is_answered :: proc(c: ^Relay_Conn) -> bool { return c.app.has_finished && c.has_asked && len(c.open) == 0 }

// ── Sockets ──

@(private = "file")
side_receive :: proc(side: ^Side, to: []u8) -> (n: int, step: Socket_Step) {
	if side.is_at_end do return 0, .Done
	if !side.may_read do return 0, .Waits
	err: net.TCP_Recv_Error
	n, err = net.recv_tcp(side.socket, to)
	#partial switch err {
	case .None:
		if n == 0 do side.is_at_end = true
		return n, .Done
	case .Would_Block, .Interrupted, .Timeout:
		side.may_read = false
		return 0, .Waits
	}
	return 0, .Failed
}

@(private = "file")
side_flush :: proc(side: ^Side) {
	if !side.is_open || side.is_deaf do return
	for side.may_write && side.sent < len(side.out) {
		n, err := net.send_tcp(side.socket, side.out[side.sent:])
		side.sent += n
		#partial switch err {
		case .None:
		case .Would_Block, .Interrupted, .Timeout: side.may_write = false
		case:
			side.is_deaf, side.sent = true, 0
			clear(&side.out)
			return
		}
	}
	if side.sent == len(side.out) {
		clear(&side.out)
		side.sent = 0
	} else if side.sent > HELD_MAX {
		remove_range(&side.out, 0, side.sent)
		side.sent = 0
	}
	if side.is_last && !side.is_told && len(side.out) == 0 {
		side.is_told = true
		_ = net.shutdown(side.socket, .Send)
	}
}

// What to wait for on this socket. Nothing when its next bytes would have nowhere to go: then the system's own buffers fill
// up, and the one who sends slows down.
@(private = "file")
side_wish :: proc(c: ^Relay_Conn, side: ^Side) -> (w: Socket_Wait) {
	if !side.is_open do return
	w.socket = net.Socket(side.socket)
	if side == &c.far && !c.is_reached { w.writes = true; return }
	w.writes = !side.may_write && !side.is_deaf && side.sent < len(side.out)
	if side.may_read || side.is_at_end || side.has_finished do return
	switch c.stage {
	case .Greeting, .Answering: w.reads = side == &c.app
	case .Meeting: w.reads = side == &c.far
	case .Judging:
	case .Moving:
		other := side == &c.app ? &c.far : &c.app
		w.reads = c.is_reached && len(other.out) - other.sent < HELD_MAX
	}
	return
}

@(private = "file")
side_close :: proc(r: ^Relay, side: ^Side, is_broken: bool) {
	tls_end_free(r.tls, &side.tls)
	if !side.is_open do return
	side.is_open = false
	if is_broken do socket_break_off(side.socket)
	else do net.close(side.socket)
	side.may_read, side.may_write, side.is_at_end, side.is_deaf = false, false, false, false
}

// The other end sees that something went wrong, and not that everything was said.
socket_break_off :: proc(socket: net.TCP_Socket) {
	_ = net.set_option(socket, .Linger, time.Duration(0))
	net.close(socket)
}

address_of_net :: proc(address: net.Address) -> Address {
	switch a in address {
	case net.IP4_Address: return address_v4(a[0], a[1], a[2], a[3])
	case net.IP6_Address: return address_v6(transmute([16]u8)a)
	}
	return {}
}

address_to_net :: proc(address: Address) -> net.Address {
	if address.is_v6 do return transmute(net.IP6_Address)address.bytes
	return net.IP4_Address{address.bytes[0], address.bytes[1], address.bytes[2], address.bytes[3]}
}

// ── What is seen ──

@(private = "file")
conn_tell :: proc(c: ^Relay_Conn, event: Event) { c.tells(c.data, event) }

@(private = "file")
conn_tell_amounts :: proc(c: ^Relay_Conn) {
	c.told_at = c.relay.now
	if c.out_new + c.inn_new == 0 do return
	conn_tell(c, Flow_Moved{c.flow, now_moment(), c.out_new, c.inn_new})
	c.out_new, c.inn_new = 0, 0
}

@(private = "file")
conn_note :: proc(c: ^Relay_Conn, bytes: []u8, is_sent: bool) {
	c.moved_at = c.relay.now
	if is_sent do c.out_new += u64(len(bytes))
	else do c.inn_new += u64(len(bytes))
	if !c.is_read do return
	at := now_moment()
	if fitting := min(len(bytes), c.policy.bytes_max - c.kept); fitting > 0 {
		c.kept += fitting
		copied := make([]u8, fitting)
		copy(copied, bytes)
		conn_tell(c, Flow_Said{c.flow, {at = at, is_outbound = is_sent, is_decrypted = c.is_decrypted, bytes = copied}})
	}
	exchanges := make([dynamic]Exchange, context.temp_allocator)
	traffic_reader_feed(c.reader, bytes, is_sent, at, &exchanges)
	for x in exchanges {
		c.has_asked = true
		is_open := x.status < 200 && x.status != 101 || x.took == 0
		for id, i in c.open do if id == x.id { unordered_remove(&c.open, i); break }
		if is_open && len(c.open) < 1_000 do append(&c.open, x.id)
		conn_tell(c, Flow_Read{c.flow, x})
	}
}

hello_clone :: proc(h: ^Hello) -> ^Hello {
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, h^)
	copied, _ := wire_take(Hello, bytes[:])
	return new_clone(copied)
}
