package ice

import "base:runtime"
import ffi "core:c"
import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:net"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

// The whole way of a connection that is read along with, over real sockets on this computer: an app, Ice, and a server, each
// with an OpenSSL of its own. The server's certificates come from another authority, `internet`, which Ice believes here.

@(private = "file")
Line :: struct { socket: net.TCP_Socket, tls: Tls_End, is_over: bool }

@(private = "file")
line_flush :: proc(l: ^Line) -> bool {
	out := make([dynamic]u8, context.temp_allocator)
	tls_end_take(&tls_loaded, l.tls, &out)
	_, err := net.send_tcp(l.socket, out[:])
	return err == nil
}

@(private = "file")
line_fill :: proc(l: ^Line) -> bool {
	piece: [16 * 1024]u8
	n, err := net.recv_tcp(l.socket, piece[:])
	if err != nil do return false
	if n == 0 { tls_end_is_over(&tls_loaded, l.tls); if l.is_over do return false; l.is_over = true }
	return tls_end_give(&tls_loaded, l.tls, piece[:n])
}

@(private = "file")
line_greet :: proc(l: ^Line) -> bool {
	if l.tls.ssl == nil do return true
	for {
		tls_loaded.ERR_clear_error()
		result := tls_loaded.SSL_do_handshake(l.tls.ssl)
		is_sent := line_flush(l)
		if result == 1 do return is_sent
		if tls_loaded.SSL_get_error(l.tls.ssl, result) != SSL_ERROR_WANT_READ || !line_fill(l) do return false
	}
}

@(private = "file")
line_send :: proc(l: ^Line, bytes: []u8) -> bool {
	if l.tls.ssl == nil {
		_, err := net.send_tcp(l.socket, bytes)
		return err == nil
	}
	for rest := bytes; len(rest) > 0; {
		n := min(len(rest), 256 * 1024)
		if tls_loaded.SSL_write(l.tls.ssl, raw_data(rest), ffi.int(n)) != ffi.int(n) || !line_flush(l) do return false
		rest = rest[n:]
	}
	return true
}

@(private = "file")
End :: enum { More, Goodbye, Cut }

@(private = "file")
line_read :: proc(l: ^Line, count: int) -> (got: [dynamic]u8, end: End) {
	piece: [16 * 1024]u8
	for len(got) < count {
		wanted := min(len(piece), count - len(got))
		if l.tls.ssl == nil {
			n, err := net.recv_tcp(l.socket, piece[:wanted])
			if err != nil do return got, .Cut
			if n == 0 do return got, .Goodbye
			append(&got, ..piece[:n])
			continue
		}
		tls_loaded.ERR_clear_error()
		n := tls_loaded.SSL_read(l.tls.ssl, raw_data(piece[:]), ffi.int(wanted))
		if n > 0 { append(&got, ..piece[:n]); continue }
		switch tls_loaded.SSL_get_error(l.tls.ssl, n) {
		case SSL_ERROR_ZERO_RETURN: return got, .Goodbye
		case SSL_ERROR_WANT_READ: if !line_fill(l) do return got, .Cut
		case: return got, .Cut
		}
	}
	return got, .More
}

@(private = "file")
line_goodbye :: proc(l: ^Line) {
	if l.tls.ssl != nil { tls_loaded.SSL_shutdown(l.tls.ssl); line_flush(l) }
	_ = net.shutdown(l.socket, .Send)
}

@(private = "file")
line_close :: proc(l: ^Line) {
	tls_end_free(&tls_loaded, &l.tls)
	net.close(l.socket)
}

@(private = "file")
Wish :: struct {
	name:           string, // what the app asks for
	server_name:    string, // who the server is, "" without TLS
	server_speaks, app_speaks: string, // as ALPN has it
	app_trusts_internet: bool, // it only believes the server's own certificate
	ice_doubts:     bool,
	asks_who:       bool, // the server wants to know who the app is
	policy:         Reading_Policy,
	program:        ^Program,
	limits:         Relay_Limits,
	port:           int, // of the server, when it isn't this one
	first:          int, // bytes that somebody read before the relay
	opens, refuses: string,
	serve:          proc(w: ^World, l: ^Line),
}

@(private = "file")
World :: struct {
	wish:      Wish,
	allocator: runtime.Allocator,
	ice, internet: Authority,
	relay:     ^Relay,
	server, front: net.TCP_Socket,
	server_port, front_port: int,
	server_ctx, app_ctx, server_certificate, server_key: rawptr,
	server_thread: ^thread.Thread,
	mutex:     sync.Mutex,
	events:    [dynamic]Event,
	ended:     sync.Sema,
	arrivals:  int, // atomic
	heard:     [dynamic]u8, // for the server's use
	served:    sync.Sema,
	flows:     u64,
}

@(private = "file")
POLICY :: Reading_Policy{is_on = true, reads_plain = true, bytes_max = 1_048_576}

@(private = "file")
context_make :: proc(anchor: []u8) -> rawptr {
	t := &tls_loaded
	ctx := t.SSL_CTX_new(t.TLS_method())
	if anchor != nil {
		certificate := tls_certificate(t, anchor)
		t.X509_STORE_add_cert(t.SSL_CTX_get_cert_store(ctx), certificate)
		t.X509_free(certificate)
		t.SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nil)
	}
	return ctx
}

@(private = "file")
choose :: proc "c" (ssl: rawptr, out: ^[^]u8, length: ^u8, offered: [^]u8, offered_length: ffi.uint, data: rawptr) -> ffi.int {
	mine := (cast(^string)data)^
	for m := mine; len(m) > 0; m = m[1 + int(m[0]):] do for o := string(offered[:offered_length]); len(o) > 0; o = o[1 + int(o[0]):] {
		if o[:1 + int(o[0])] == m[:1 + int(m[0])] { out^, length^ = raw_data(o[1:]), o[0]; return SSL_TLSEXT_ERR_OK }
	}
	return SSL_TLSEXT_ERR_NOACK
}

@(private = "file")
listen_here :: proc() -> (net.TCP_Socket, int) {
	socket, _ := net.listen_tcp({net.IP4_Loopback, 0})
	place, _ := net.bound_endpoint(socket)
	return socket, place.port
}

@(private = "file")
world_make :: proc(t: ^testing.T, wish: Wish) -> ^World {
	if tls_load() == nil { log.info("no OpenSSL 3 here, so this isn’t tried"); return nil }
	w := new(World)
	w.wish, w.allocator = wish, context.allocator
	if w.wish.name == "" do w.wish.name = "shop.example"
	if w.wish.limits == {} do w.wish.limits = RELAY_LIMITS
	if !w.wish.policy.is_on do w.wish.policy = POLICY
	w.ice, _ = authority_make()
	w.internet, _ = authority_make()
	problem: string
	w.relay, problem = relay_open(w.ice, w.wish.limits, wish.ice_doubts ? w.ice.certificate : w.internet.certificate)
	testing.expect_value(t, problem, "")
	w.server, w.server_port = listen_here()
	w.front, w.front_port = listen_here()
	if wish.server_name != "" {
		ssl := &tls_loaded
		w.server_ctx = context_make(nil)
		s, _ := authority_signer(w.internet)
		defer authority_signer_clear(&s)
		der := authority_leaf(&s, wish.server_name, now_moment(), context.temp_allocator)
		certificate, key := tls_certificate(ssl, der), tls_key(ssl, authority_leaf_key(&s, context.temp_allocator))
		// Any certificate of the app's will do, as long as it has one.
		if wish.asks_who do ssl.SSL_CTX_set_verify(w.server_ctx, SSL_VERIFY_PEER | 2, rawptr(proc "c" (is_fine: ffi.int, store: rawptr) -> ffi.int { return 1 }))
		w.app_ctx = context_make((wish.app_trusts_internet ? w.internet : w.ice).certificate)
		if wish.server_speaks != "" do ssl.SSL_CTX_set_alpn_select_cb(w.server_ctx, choose, &w.wish.server_speaks)
		w.server_certificate, w.server_key = certificate, key
	}
	w.server_thread = thread.create_and_start_with_poly_data(w, serve_run)
	return w
}

@(private = "file")
serve_run :: proc(w: ^World) {
	context.allocator = w.allocator
	defer tls_loaded.OPENSSL_thread_stop()
	for {
		socket, _, err := net.accept_tcp(w.server)
		if err != nil do return
		if sync.atomic_load(&w.flows) == max(u64) { net.close(socket); return }
		sync.atomic_add(&w.arrivals, 1)
		l := Line{socket = socket}
		if w.server_ctx != nil {
			l.tls, _ = tls_end_make(&tls_loaded, w.server_ctx, true, nil)
			tls_loaded.SSL_use_certificate(l.tls.ssl, w.server_certificate)
			tls_loaded.SSL_use_PrivateKey(l.tls.ssl, w.server_key)
		}
		if line_greet(&l) do w.wish.serve(w, &l)
		line_close(&l)
		sync.sema_post(&w.served)
		free_all(context.temp_allocator)
	}
}

@(private = "file")
hears :: proc(data: rawptr, event: Event) {
	w := cast(^World)data
	{
		sync.guard(&w.mutex)
		append(&w.events, event)
	}
	if _, is_end := event.(Flow_Closed); is_end do sync.sema_post(&w.ended)
}

// The app, and what the system would do to hand its connection to Ice.
@(private = "file")
app_connect :: proc(w: ^World) -> Line {
	socket, _ := net.dial_tcp(net.Endpoint{net.IP4_Loopback, w.front_port})
	theirs, _, _ := net.accept_tcp(w.front)
	first := make([]u8, w.wish.first, context.temp_allocator)
	l := Line{socket = socket}
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	if w.app_ctx != nil {
		ssl := &tls_loaded
		l.tls, _ = tls_end_make(ssl, w.app_ctx, false, nil)
		name := strings.clone_to_cstring(w.wish.name, context.temp_allocator)
		ssl.SSL_ctrl(l.tls.ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, rawptr(name))
		ssl.SSL_set1_host(l.tls.ssl, name)
		if speaks := w.wish.app_speaks; speaks != "" do ssl.SSL_set_alpn_protos(l.tls.ssl, raw_data(speaks), ffi.uint(len(speaks)))
		if w.wish.asks_who { ssl.SSL_use_certificate(l.tls.ssl, w.server_certificate); ssl.SSL_use_PrivateKey(l.tls.ssl, w.server_key) }
		if len(first) > 0 {
			ssl.SSL_do_handshake(l.tls.ssl)
			line_flush(&l)
		}
	}
	for at := 0; at < len(first); {
		n, _ := net.recv_tcp(theirs, first[at:])
		at += n
	}
	// The server’s thread looks at the count, to know when it is over.
	flow := sync.atomic_add(&w.flows, 1) + 1
	relay_take(w.relay, {
		flow = flow, client = theirs, server = {net.IP4_Loopback, w.wish.port != 0 ? w.wish.port : w.server_port}, host = w.wish.name, policy = &w.wish.policy,
		first = first, tells = hears, data = w, program = w.wish.program, opens = w.wish.opens, refuses = w.wish.refuses,
	})
	return l
}

@(private = "file")
world_wait :: proc(t: ^testing.T, w: ^World, loc := #caller_location) { testing.expect(t, sync.sema_wait_with_timeout(&w.ended, 10 * time.Second), "it never ended", loc = loc) }

@(private = "file")
world_free :: proc(w: ^World) {
	if w == nil do return
	relay_close(w.relay)
	// The next one it accepts is the last.
	sync.atomic_store(&w.flows, max(u64))
	if last, err := net.dial_tcp(net.Endpoint{net.IP4_Loopback, w.server_port}); err == nil do net.close(last)
	thread.join(w.server_thread)
	thread.destroy(w.server_thread)
	net.close(w.server)
	net.close(w.front)
	if w.server_ctx != nil {
		tls_loaded.SSL_CTX_free(w.server_ctx)
		tls_loaded.SSL_CTX_free(w.app_ctx)
		tls_loaded.X509_free(w.server_certificate)
		tls_loaded.EVP_PKEY_free(w.server_key)
	}
	for event in w.events do event_free(event)
	delete(w.events)
	delete(w.heard)
	authority_free(&w.ice)
	authority_free(&w.internet)
	free(w)
}

@(private = "file")
Seen_Flow :: struct { said, heard: string, is_decrypted: bool, out, inn: u64, name, unread: string, certificate: ^Certificate_Info, exchanges, closed: int }

// What Ice told about one connection. It lives as long as the world.
@(private = "file")
seen_of :: proc(w: ^World, flow: u64) -> (s: Seen_Flow) {
	sync.guard(&w.mutex)
	said, heard := make([dynamic]u8, context.temp_allocator), make([dynamic]u8, context.temp_allocator)
	for event in w.events do #partial switch e in event {
	case Flow_Said: if e.id == flow {
		append(e.chunk.is_outbound ? &said : &heard, ..e.chunk.bytes)
		s.is_decrypted = e.chunk.is_decrypted
	}
	case Flow_Moved: if e.id == flow { s.out += e.out; s.inn += e.inn }
	case Flow_Greeted: if e.id == flow { s.name = e.hello.name; if e.hello.certificate != nil do s.certificate = e.hello.certificate }
	case Flow_Unread: if e.id == flow do s.unread = e.why
	case Flow_Read: if e.id == flow do s.exchanges += 1
	case Flow_Closed: if e.id == flow do s.closed += 1
	}
	s.said, s.heard = string(said[:]), string(heard[:])
	return
}

@(private = "file")
REQUEST :: "GET /cart HTTP/1.1\r\nHost: shop.example\r\n\r\n"
@(private = "file")
HTTP1 :: "\x08http/1.1"
@(private = "file")
BOTH :: "\x02h2\x08http/1.1"

@(private = "file")
answer_with :: proc(body: string) -> []u8 { return transmute([]u8)fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body) }

@(private = "file")
serve_apples :: proc(w: ^World, l: ^Line) {
	got, _ := line_read(l, len(REQUEST))
	delete(got)
	line_send(l, answer_with("two apples"))
	line_goodbye(l)
	rest, _ := line_read(l, 1)
	delete(rest)
}

@(private = "file")
expect_apples :: proc(t: ^testing.T, l: ^Line, loc := #caller_location) {
	testing.expect(t, line_send(l, transmute([]u8)string(REQUEST)), loc = loc)
	whole := answer_with("two apples")
	got, _ := line_read(l, len(whole))
	defer delete(got)
	testing.expect_value(t, string(got[:]), string(whole), loc = loc)
}

@(test)
an_app_gets_the_answer_it_asked_for_and_ice_reads_both :: proc(t: ^testing.T) {
	w := world_make(t, {server_name = "shop.example", server_speaks = HTTP1, app_speaks = HTTP1, serve = serve_apples})
	if w == nil do return
	defer world_free(w)
	l := app_connect(w)
	testing.expect(t, line_greet(&l))
	shown := tls_end_chain(&tls_loaded, l.tls)
	testing.expect(t, len(shown) == 2 && string(shown[1]) == string(w.ice.certificate), "the app is shown Ice’s authority as well")
	expect_apples(t, &l)
	line_close(&l)
	world_wait(t, w)
	s := seen_of(w, 1)
	testing.expect_value(t, s.said, REQUEST)
	testing.expect_value(t, s.heard, string(answer_with("two apples")))
	testing.expect(t, s.is_decrypted && s.out == len(REQUEST) && s.inn == u64(len(s.heard)) && s.closed == 1 && s.unread == "")
	testing.expect_value(t, s.name, "shop.example")
	testing.expect(t, s.certificate != nil && s.certificate.subject == "shop.example")
}

@(test)
nothing_is_sent_to_a_server_that_cannot_prove_who_it_is :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, 1_000)
		append(&w.heard, ..got[:])
		delete(got)
	}
	for wish in ([?]Wish{{server_name = "shop.example", ice_doubts = true, serve = serve}, {server_name = "evil.example", serve = serve}}) {
		w := world_make(t, wish)
		if w == nil do return
		defer world_free(w)
		l := app_connect(w)
		testing.expect(t, !line_greet(&l))
		line_close(&l)
		world_wait(t, w)
		sync.sema_wait_with_timeout(&w.served, time.Second)
		s := seen_of(w, 1)
		testing.expect(t, len(w.heard) == 0 && s.said == "" && s.closed == 1 && strings.contains(s.unread, "shop.example"), s.unread)
		testing.expect_value(t, sync.atomic_load(&w.arrivals), 1)
	}
}

@(test)
the_app_speaks_the_protocol_that_the_server_chose :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) { got, _ := line_read(l, 1); delete(got) }
	for pair in ([?][3]string{{BOTH, BOTH, "h2"}, {HTTP1, BOTH, "http/1.1"}, {"", BOTH, ""}, {BOTH, HTTP1, "http/1.1"}, {BOTH, "", ""}}) {
		w := world_make(t, {server_name = "shop.example", server_speaks = pair[0], app_speaks = pair[1], serve = serve})
		if w == nil do return
		defer world_free(w)
		l := app_connect(w)
		testing.expect(t, line_greet(&l))
		chosen: [^]u8
		length: ffi.uint
		tls_loaded.SSL_get0_alpn_selected(l.tls.ssl, &chosen, &length)
		testing.expect_value(t, string(chosen[:length]), pair[2])
		line_close(&l)
		world_wait(t, w)
	}
}

@(test)
what_ice_may_not_read_passes_with_the_servers_own_certificate :: proc(t: ^testing.T) {
	except, elsewhere := POLICY, POLICY
	except.except = {"shop.example"}
	elsewhere.sites = {"other.example"}
	app := Program{path = "/usr/bin/app"}
	for wish in ([?]Wish{
		{policy = except}, // the exception list
		{policy = elsewhere, program = &app}, // the same address, but not the site that was asked for
		{app_speaks = "\x04smtp", server_speaks = "\x04smtp"}, // no HTTP
	}) {
		wish := wish
		wish.server_name, wish.app_trusts_internet, wish.serve = "shop.example", true, serve_apples
		w := world_make(t, wish)
		if w == nil do return
		defer world_free(w)
		l := app_connect(w)
		testing.expect(t, line_greet(&l))
		expect_apples(t, &l)
		line_close(&l)
		world_wait(t, w)
		s := seen_of(w, 1)
		testing.expect(t, s.said == "" && s.heard == "" && s.exchanges == 0 && s.name == "shop.example" && s.certificate == nil)
		testing.expect(t, s.inn > 200 && (s.unread != "" || wish.program != nil))
		testing.expect_value(t, sync.atomic_load(&w.arrivals), 1)
	}
}

@(test)
an_app_that_only_believes_one_certificate_is_left_alone_after_the_first_time :: proc(t: ^testing.T) {
	limits := RELAY_LIMITS
	limits.forgives = 1
	w := world_make(t, {server_name = "shop.example", app_trusts_internet = true, limits = limits, serve = serve_apples})
	if w == nil do return
	defer world_free(w)
	for is_fine, i in ([?]bool{false, true, true, false}) {
		if i == 3 do time.sleep(1_100 * time.Millisecond) // then Ice tries again
		l := app_connect(w)
		testing.expect_value(t, line_greet(&l), is_fine)
		if is_fine do expect_apples(t, &l)
		line_close(&l)
		world_wait(t, w)
		s := seen_of(w, u64(i + 1))
		testing.expect(t, s.unread != "" && s.said == "" && s.closed == 1)
	}
}

@(test)
a_server_that_asks_who_the_app_is_gets_the_app_itself :: proc(t: ^testing.T) {
	w := world_make(t, {server_name = "shop.example", asks_who = true, app_trusts_internet = true, serve = serve_apples})
	if w == nil do return
	defer world_free(w)
	for i in 1 ..= 2 {
		l := app_connect(w)
		testing.expect(t, line_greet(&l))
		expect_apples(t, &l)
		line_close(&l)
		world_wait(t, w)
		s := seen_of(w, u64(i))
		testing.expect(t, strings.contains(s.unread, "certificate that only the app has") && s.said == "" && s.closed == 1)
	}
	testing.expect_value(t, sync.atomic_load(&w.arrivals), 3) // the second time Ice knows, and doesn't ask first
}

@(test)
large_bodies_arrive_whole_in_both_directions :: proc(t: ^testing.T) {
	UP, DOWN :: 3_000_000, 8_000_000
	pattern :: proc(n: int, step: int) -> []u8 { b := make([]u8, n); for &v, i in b do v = u8(i * step >> 3); return b }
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, UP)
		append(&w.heard, ..got[:])
		delete(got)
		down := pattern(DOWN, 17)
		line_send(l, down)
		delete(down)
		line_goodbye(l)
		rest, _ := line_read(l, 1)
		delete(rest)
	}
	for name in ([?]string{"shop.example", ""}) {
		w := world_make(t, {server_name = name, serve = serve})
		if w == nil do return
		defer world_free(w)
		up, down := pattern(UP, 31), pattern(DOWN, 17)
		defer delete(up)
		defer delete(down)
		copy(up, "PUT ")
		l := app_connect(w)
		testing.expect(t, line_greet(&l) && line_send(&l, up))
		got, end := line_read(&l, DOWN + 1)
		defer delete(got)
		testing.expect(t, string(got[:]) == string(down) && end == .Goodbye)
		line_close(&l)
		world_wait(t, w)
		testing.expect(t, string(w.heard[:]) == string(up))
		s := seen_of(w, 1)
		testing.expect(t, s.out == UP && s.inn == DOWN && len(s.said) + len(s.heard) == POLICY.bytes_max && s.is_decrypted == (name != ""))
	}
}

@(test)
an_app_that_finished_talking_still_gets_the_answer :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, len(REQUEST) + 1)
		delete(got)
		time.sleep(1_300 * time.Millisecond)
		line_send(l, answer_with("late"))
		line_goodbye(l)
	}
	for name in ([?]string{"shop.example", ""}) {
		w := world_make(t, {server_name = name, serve = serve})
		if w == nil do return
		defer world_free(w)
		l := app_connect(w)
		testing.expect(t, line_greet(&l) && line_send(&l, transmute([]u8)string(REQUEST)))
		line_goodbye(&l)
		got, end := line_read(&l, 1_000)
		defer delete(got)
		testing.expect(t, string(got[:]) == string(answer_with("late")) && end == .Goodbye)
		line_close(&l)
		world_wait(t, w)
	}
}

@(test)
a_connection_that_was_cut_off_looks_cut_off :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, len(REQUEST))
		delete(got)
		line_send(l, transmute([]u8)string("half of"))
		_ = net.shutdown(l.socket, .Send) // no goodbye
		rest, end := line_read(l, 1)
		append(&w.heard, end == .Cut ? 'c' : 'g')
		delete(rest)
	}
	w := world_make(t, {server_name = "shop.example", serve = serve})
	if w == nil do return
	defer world_free(w)
	l := app_connect(w)
	testing.expect(t, line_greet(&l) && line_send(&l, transmute([]u8)string(REQUEST)))
	got, end := line_read(&l, 1_000)
	defer delete(got)
	testing.expect(t, string(got[:]) == "half of" && end == .Cut)
	_ = net.shutdown(l.socket, .Send)
	world_wait(t, w)
	line_close(&l)
	sync.sema_wait_with_timeout(&w.served, 5 * time.Second)
	testing.expect_value(t, string(w.heard[:]), "c")
}

@(test)
a_server_that_speaks_first_is_heard :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		line_send(l, transmute([]u8)string("220 ready\r\n"))
		got, _ := line_read(l, 6)
		line_send(l, got[:])
		delete(got)
		line_goodbye(l)
	}
	limits := RELAY_LIMITS
	limits.opening = 0.08
	w := world_make(t, {limits = limits, serve = serve})
	if w == nil do return
	defer world_free(w)
	l := app_connect(w)
	hello, _ := line_read(&l, 11)
	defer delete(hello)
	testing.expect_value(t, string(hello[:]), "220 ready\r\n")
	line_send(&l, transmute([]u8)string("EHLO\r\n"))
	echo, _ := line_read(&l, 6)
	defer delete(echo)
	testing.expect_value(t, string(echo[:]), "EHLO\r\n")
	line_close(&l)
	world_wait(t, w)
	s := seen_of(w, 1)
	testing.expect(t, s.out == 6 && s.inn == 17)
}

@(test)
an_app_hears_that_a_server_is_not_there :: proc(t: ^testing.T) {
	gone, port := listen_here()
	net.close(gone)
	for refuses in ([?]string{"", "HTTP/1.1 502 X\r\n\r\n"}) {
		w := world_make(t, {port = port, opens = "HTTP/1.1 200 X\r\n\r\n", refuses = refuses, serve = serve_apples})
		if w == nil do return
		defer world_free(w)
		l := app_connect(w)
		got, _ := line_read(&l, 1_000)
		defer delete(got)
		testing.expect_value(t, string(got[:]), refuses)
		line_close(&l)
		world_wait(t, w)
		s := seen_of(w, 1)
		testing.expect(t, s.out == 0 && s.inn == 0 && s.closed == 1)
	}
}

@(test)
a_proxy_only_says_yes_once_the_server_is_reached :: proc(t: ^testing.T) {
	OPENS :: "HTTP/1.1 200 X\r\n\r\n"
	w := world_make(t, {server_name = "shop.example", opens = OPENS, serve = serve_apples})
	if w == nil do return
	defer world_free(w)
	l := app_connect(w)
	plain := Line{socket = l.socket}
	got, _ := line_read(&plain, len(OPENS))
	defer delete(got)
	testing.expect_value(t, string(got[:]), OPENS)
	testing.expect(t, line_greet(&l))
	expect_apples(t, &l)
	line_close(&l)
	world_wait(t, w)
	testing.expect_value(t, seen_of(w, 1).said, REQUEST)
}

@(test)
a_side_that_never_says_goodbye_does_not_keep_it_open_for_good :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		_ = net.set_option(l.socket, .Receive_Timeout, 5 * time.Second)
		for { got, end := line_read(l, 1_000); n := len(got); delete(got); if end == .Cut || n == 0 do break }
		time.sleep(700 * time.Millisecond)
	}
	limits := RELAY_LIMITS
	limits.last_words, limits.handshake = 0.2, 0.3
	w := world_make(t, {limits = limits, serve = serve})
	if w == nil do return
	defer world_free(w)
	started := time.tick_now()
	l := app_connect(w)
	line_send(&l, transmute([]u8)string(REQUEST))
	line_goodbye(&l)
	world_wait(t, w)
	testing.expect(t, time.tick_since(started) < 600 * time.Millisecond)
	line_close(&l)
	// And one whose server never greets back.
	w.app_ctx = context_make(w.ice.certificate)
	defer { tls_loaded.SSL_CTX_free(w.app_ctx); w.app_ctx = nil }
	l = app_connect(w)
	testing.expect(t, !line_greet(&l))
	world_wait(t, w)
	line_close(&l)
}

@(test)
a_slow_app_slows_the_server_down_and_nothing_piles_up :: proc(t: ^testing.T) {
	SIZE :: 48 * 1024 * 1024
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, len(REQUEST))
		delete(got)
		piece := make([]u8, 256 * 1024)
		defer delete(piece)
		for sent := 0; sent < SIZE; sent += len(piece) {
			if !line_send(l, piece) do return
			sync.atomic_add(&w.wish.first, len(piece))
		}
		line_goodbye(l)
	}
	w := world_make(t, {server_name = "shop.example", serve = serve})
	if w == nil do return
	defer world_free(w)
	l := app_connect(w)
	testing.expect(t, line_greet(&l))
	line_send(&l, transmute([]u8)string(REQUEST))
	time.sleep(500 * time.Millisecond)
	testing.expect(t, sync.atomic_load(&w.wish.first) < SIZE / 2, "the systems’ own buffers take a few MB")
	got, end := line_read(&l, SIZE + 1)
	defer delete(got)
	testing.expect(t, len(got) == SIZE && end == .Goodbye)
	line_close(&l)
	world_wait(t, w)
}

@(test)
a_greeting_in_small_pieces_or_read_before_is_still_one :: proc(t: ^testing.T) {
	for first in ([?]int{1, 40, 200}) {
		w := world_make(t, {server_name = "shop.example", first = first, serve = serve_apples})
		if w == nil do return
		defer world_free(w)
		l := app_connect(w)
		testing.expect(t, line_greet(&l))
		expect_apples(t, &l)
		line_close(&l)
		world_wait(t, w)
		testing.expect_value(t, seen_of(w, 1).said, REQUEST)
	}
}

// Whatever an app says, the server gets exactly that when Ice can't read it.
@(test)
noise_passes_through_as_it_came :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, 100_000)
		{
			sync.guard(&w.mutex)
			clear(&w.heard)
			append(&w.heard, ..got[:])
		}
		delete(got)
		line_goodbye(l)
	}
	limits := RELAY_LIMITS
	limits.opening = 0.05
	w := world_make(t, {limits = limits, serve = serve})
	if w == nil do return
	defer world_free(w)
	for round in 0 ..< 300 {
		noise := make([]u8, 1 + rand.int_max(round % 50 == 0 ? 90_000 : 400), context.temp_allocator)
		for &b in noise do b = u8(rand.int_max(256))
		if round % 3 > 0 do copy(noise, "\x16\x03\x01\x01\x00\x01\x00\x00\xfc\x03\x03")
		if round % 3 == 1 && len(noise) > 5 do noise[3], noise[4] = u8((len(noise) - 5) >> 8 & 0x3f), u8(len(noise) - 5)
		l := app_connect(w)
		line_send(&l, noise)
		line_goodbye(&l)
		rest, _ := line_read(&l, 1)
		delete(rest)
		line_close(&l)
		world_wait(t, w)
		testing.expect(t, sync.sema_wait_with_timeout(&w.served, 5 * time.Second))
		testing.expect(t, string(w.heard[:]) == string(noise), "the server got something else")
		if testing.failed(t) do return
	}
}

@(test)
many_at_once_all_get_their_own_answer :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, len(REQUEST))
		line_send(l, got[:])
		delete(got)
	}
	w := world_make(t, {serve = serve})
	if w == nil do return
	defer world_free(w)
	lines: [100]Line // as many as a system lets wait for one server
	for &l in lines do l = app_connect(w)
	for &l, i in lines do line_send(&l, transmute([]u8)fmt.tprintf("GET /%03d%s", i, REQUEST[8:]))
	for &l, i in lines {
		got, _ := line_read(&l, len(REQUEST))
		testing.expect_value(t, string(got[:]), fmt.tprintf("GET /%03d%s", i, REQUEST[8:]))
		delete(got)
		line_close(&l)
	}
	for _ in lines do world_wait(t, w)
	for i in 1 ..= len(lines) do testing.expect_value(t, seen_of(w, u64(i)).closed, 1)
}

// ── Through the proxy ──

@(private = "file")
proxy_world :: proc(t: ^testing.T, wish: Wish, asks: proc(data: rawptr, asked: Proxy_Asked) -> Proxy_Answer) -> (w: ^World, p: ^Proxy) {
	wish := wish
	wish.name = "localhost"
	if !wish.policy.is_on {
		wish.policy = POLICY
		wish.policy.sites = {"localhost"}
	}
	w = world_make(t, wish)
	if w == nil do return
	problem: string
	p, problem = proxy_open(w.relay, w.wish.policy, w, asks, hears)
	testing.expect_value(t, problem, "")
	return
}

@(private = "file")
asks_nothing :: proc(data: rawptr, asked: Proxy_Asked) -> Proxy_Answer {
	w := cast(^World)data
	return {flow = sync.atomic_add(&w.flows, 1) + 1}
}

@(private = "file")
proxy_dial :: proc(p: ^Proxy) -> Line {
	socket, _ := net.dial_tcp(net.Endpoint{net.IP4_Loopback, p.port})
	_ = net.set_option(socket, .Receive_Timeout, 10 * time.Second)
	return {socket = socket}
}

@(private = "file")
proxy_say :: proc(p: ^Proxy, text: string) -> string {
	l := proxy_dial(p)
	defer line_close(&l)
	line_send(&l, transmute([]u8)text)
	got, _ := line_read(&l, 100_000)
	defer delete(got)
	return strings.clone(string(got[:]), context.temp_allocator)
}

@(test)
a_program_that_asks_the_proxy_is_read_when_the_reader_wants_it :: proc(t: ^testing.T) {
	not_wanted := POLICY
	not_wanted.sites = {"shop.example"}
	for policy in ([?]Reading_Policy{{}, not_wanted}) {
		w, p := proxy_world(t, {server_name = "localhost", app_trusts_internet = policy.is_on, policy = policy, serve = serve_apples}, asks_nothing)
		if w == nil do return
		defer world_free(w)
		defer proxy_close(p)
		l := proxy_dial(p)
		OPEN :: "HTTP/1.1 200 Connection established\r\n\r\n"
		line_send(&l, transmute([]u8)fmt.tprintf("CONNECT localhost:%d HTTP/1.1\r\nHost: localhost\r\n\r\n", w.server_port))
		said, _ := line_read(&l, len(OPEN))
		defer delete(said)
		testing.expect_value(t, string(said[:]), OPEN)
		l.tls, _ = tls_end_make(&tls_loaded, w.app_ctx, false, nil)
		name: cstring = "localhost"
		tls_loaded.SSL_ctrl(l.tls.ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, rawptr(name))
		tls_loaded.SSL_set1_host(l.tls.ssl, "localhost")
		testing.expect(t, line_greet(&l))
		expect_apples(t, &l)
		line_close(&l)
		world_wait(t, w)
		testing.expect_value(t, seen_of(w, 1).said, policy.is_on ? "" : REQUEST)
	}
}

@(test)
a_plain_request_reaches_the_server_as_if_nobody_were_between :: proc(t: ^testing.T) {
	serve :: proc(w: ^World, l: ^Line) {
		got, _ := line_read(l, len("POST /a?b HTTP/1.1\r\nHost: localhost:\r\nX: y\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc") + 5)
		append(&w.heard, ..got[:])
		delete(got)
		line_send(l, transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
		// It stays open, against the wish of the request, and would take another one.
		more, _ := line_read(l, 1)
		append(&w.heard, ..more[:])
		delete(more)
	}
	w, p := proxy_world(t, {serve = serve}, asks_nothing)
	if w == nil do return
	defer world_free(w)
	defer proxy_close(p)
	l := proxy_dial(p)
	line_send(&l, transmute([]u8)fmt.tprintf("POST http://localhost:%d/a?b HTTP/1.1\r\nHost: other\r\nX: y\r\nProxy-Authorization: secret\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nab", w.server_port))
	line_send(&l, transmute([]u8)string("c"))
	got, _ := line_read(&l, len("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	testing.expect(t, strings.has_suffix(string(got[:]), "\r\n\r\nok"))
	delete(got)
	// The next one is for somebody else, and mustn't get to this server.
	line_send(&l, transmute([]u8)string("GET http://bank.example/ HTTP/1.1\r\nCookie: secret\r\n\r\n"))
	world_wait(t, w)
	line_close(&l)
	testing.expect(t, sync.sema_wait_with_timeout(&w.served, 5 * time.Second))
	whole := fmt.tprintf("POST /a?b HTTP/1.1\r\nHost: localhost:%d\r\nX: y\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc", w.server_port)
	testing.expect_value(t, string(w.heard[:]), whole)
	testing.expect_value(t, seen_of(w, 1).said, whole)
}

@(test)
the_proxy_says_no_in_words_a_program_understands :: proc(t: ^testing.T) {
	asks :: proc(data: rawptr, asked: Proxy_Asked) -> Proxy_Answer {
		return {flow = 1, refuses = asked.server.port == 9, program = new_clone(Program{path = strings.clone("/app")})}
	}
	w, p := proxy_world(t, {serve = serve_apples}, asks)
	if w == nil do return
	defer world_free(w)
	defer proxy_close(p)
	gone, port := listen_here()
	net.close(gone)
	idle := proxy_dial(p) // says nothing, and is in nobody's way
	defer line_close(&idle)
	for pair in ([?][2]string{
		{"CONNECT localhost:9 HTTP/1.1\r\n\r\n", "HTTP/1.1 403 "},
		{fmt.tprintf("CONNECT localhost:%d HTTP/1.1\r\n\r\n", port), "HTTP/1.1 502 "},
		{fmt.tprintf("CONNECT localhost:%d HTTP/1.1\r\n\r\n", p.port), "HTTP/1.1 404 "},
		{"GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 404 "},
		{"GET /ice-1.pac HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n"},
		{"hello\r\n\r\n", "HTTP/1.1 400 "},
	}) {
		got := proxy_say(p, pair[0])
		testing.expectf(t, strings.has_prefix(got, pair[1]), "%q got %q", pair[0], got)
	}
	testing.expect(t, strings.has_suffix(proxy_script_address(p, context.temp_allocator), "/ice-1.pac"))
	proxy_set_policy(p, {})
	testing.expect(t, strings.has_suffix(proxy_script_address(p, context.temp_allocator), "/ice-2.pac"))
	testing.expect(t, !strings.contains(proxy_say(p, "GET /ice-2.pac HTTP/1.1\r\n\r\n"), "PROXY"))
	testing.expect_value(t, sync.atomic_load(&w.arrivals), 0)
}

@(test)
what_a_program_asks_a_proxy_is_understood_or_refused :: proc(t: ^testing.T) {
	is_fine :: proc(text: string) -> bool { wish, _ := proxy_read_head(transmute([]u8)text); return wish.host != "" }
	wish, _ := proxy_read_head(transmute([]u8)string("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n\x16\x03"))
	testing.expect(t, wish.host == "2001:db8::1" && wish.port == 443 && wish.is_tunnel && string(wish.first) == "\x16\x03")
	wish, _ = proxy_read_head(transmute([]u8)string("GET http://Shop.Example?a HTTP/1.1\r\n\r\n"))
	testing.expect(t, wish.host == "shop.example" && wish.port == 80)
	testing.expect_value(t, string(wish.first), "GET /?a HTTP/1.1\r\nHost: Shop.Example\r\nConnection: close\r\n\r\n")
	testing.expect(t, is_fine("POST http://a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"))
	for text in ([?]string{
		"CONNECT a HTTP/1.1\r\n\r\n", "CONNECT a:0 HTTP/1.1\r\n\r\n", "CONNECT a:65536 HTTP/1.1\r\n\r\n", "CONNECT a:1 HTTP/2\r\n\r\n", "CONNECT ::1:1 HTTP/1.1\r\n\r\n",
		"GET http://me:secret@a/ HTTP/1.1\r\n\r\n", "GET ftp://a/ HTTP/1.1\r\n\r\n", "GET http://a/ HTTP/1.1\r\nX: 1\r\n goes on\r\n\r\n", "GET http://a/ HTTP/1.1\r\nX : 1\r\n\r\n",
		"GET http://a/ HTTP/1.1\r\nX: 1\nY: 2\r\n\r\n", "GET http://a/\tb HTTP/1.1\r\n\r\n",
		"POST http://a/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na", "POST http://a/ HTTP/1.1\r\nContent-Length: +1\r\n\r\na",
		"POST http://a/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "POST http://a/ HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
		"GET http://a/ HTTP/1.1\r\n\r\nGET http://b/ HTTP/1.1\r\n\r\n", "POST http://a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX",
	}) {
		testing.expect(t, !is_fine(text), text)
	}

	// The end of a body in pieces is found wherever it is cut in two, and nothing after it is let through.
	CHUNKS :: "5;a=b\r\nhello\r\nA\r\n0123456789\r\n000\r\nTrailer: x\r\n\r\n"
	for cut in 0 ..= len(CHUNKS) {
		rest := Request_Rest{kind = .Chunks}
		text := transmute([]u8)string(CHUNKS)
		testing.expect(t, request_takes(&rest, text[:cut]) && request_takes(&rest, text[cut:]) && rest.stage == .Over && !request_takes(&rest, {'G'}))
	}

	seeds := [?]string{"CONNECT a.example:443 HTTP/1.1\r\nHost: a\r\n\r\nxyz", "POST http://a.example:81/x?y HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc", "PUT http://a/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNKS}
	for round in 0 ..< NOISE_ROUNDS {
		noise := slice.clone(transmute([]u8)seeds[round % len(seeds)], context.temp_allocator)
		for _ in 0 ..= rand.int_max(4) do noise[rand.int_max(len(noise))] = u8(rand.int_max(256))
		got, refusal := proxy_read_head(noise[:len(noise) - rand.int_max(4)])
		testing.expect(t, (got.host != "" || got.asks_script) == (refusal == ""))
		if got.host != "" do testing.expect(t, tls_name_of(got.host) == got.host && got.port > 0 && got.port < 65_536)
		if round % 256 == 0 do free_all(context.temp_allocator)
	}
}

@(test)
the_script_only_sends_to_ice_what_may_be_read :: proc(t: ^testing.T) {
	sites := proxy_script({is_on = true, sites = {"Shop.example", "\"};evil()//"}, except = {"bank.example"}}, 81)
	testing.expect(t, strings.contains(sites, `sites = {"shop.example":1}`) && strings.contains(sites, `except = {"bank.example":1}`) && strings.contains(sites, "if (false || isIn(sites"))
	testing.expect(t, !strings.contains(sites, "evil") && !strings.contains(sites, "}}") && strings.count(sites, "{") == strings.count(sites, "}"))
	apps := proxy_script({is_on = true, paths = {"/app"}}, 81)
	testing.expect(t, strings.contains(apps, `if (true || isIn(sites, host)) return "PROXY 127.0.0.1:81; DIRECT";`))
	testing.expect(t, !strings.contains(proxy_script({sites = {"shop.example"}}, 81), "PROXY"))
}
