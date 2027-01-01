package ice

import "core:fmt"
import "core:math/rand"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

@(private = "file")
Shop :: struct { m: ^Metrics, s: ^Store }

@(private = "file")
shop_open :: proc(t: ^testing.T, patience := METRICS_PATIENCE, port := 0) -> (shop: Shop, ok: bool) {
	problem: string
	shop.m, problem = metrics_open(port, 0, proc(m: ^Metrics) {}, patience)
	if !testing.expect(t, shop.m != nil, problem) do return
	shop.s = store_make()
	return shop, true
}

@(private = "file")
shop_close :: proc(shop: Shop) { metrics_close(shop.m); store_free(shop.s) }

@(private = "file")
visit :: proc(t: ^testing.T, shop: Shop, pieces: ..string) -> net.TCP_Socket {
	socket, err := net.dial_tcp(net.IP4_Loopback, shop.m.port)
	testing.expect_value(t, err, nil)
	_ = net.set_option(socket, .Receive_Timeout, 5 * time.Millisecond)
	for piece, i in pieces {
		if i > 0 do time.sleep(5 * time.Millisecond)
		_, _ = net.send_tcp(socket, transmute([]u8)piece)
	}
	return socket
}

// Reads until the other side is done, or `until` was said. The test's thread is the main thread, so it counts in between.
@(private = "file")
hear :: proc(shop: Shop, socket: net.TCP_Socket, until := "") -> (heard: string, is_over: bool) {
	b := strings.builder_make(context.temp_allocator)
	room: [16_384]u8
	for watch := time.tick_now(); time.tick_since(watch) < 10 * time.Second; {
		if shop.m != nil do metrics_give(shop.m, shop.s, nil)
		n, err := net.recv_tcp(socket, room[:])
		if err == .Would_Block || err == .Timeout || err == .Interrupted do continue
		if err != nil || n <= 0 do return strings.to_string(b), true
		strings.write_bytes(&b, room[:n])
		if until != "" && strings.contains(strings.to_string(b), until) do break
	}
	return strings.to_string(b), false
}

@(private = "file")
answer_to :: proc(t: ^testing.T, shop: Shop, pieces: ..string) -> string {
	socket := visit(t, shop, ..pieces)
	defer net.close(socket)
	heard, is_over := hear(shop, socket)
	testing.expect(t, is_over, "it was never let go")
	return heard
}

@(test)
other_programs_can_read_the_numbers :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	s := shop.s
	metrics_begin(shop.m, s)
	store_apply(s, flow_make(1, 100))
	store_apply(s, flow_make(2, 100, "/opt/a \"b\"", "b.example"))
	store_apply(s, Flow_Moved{1, 101, 250, 1_000})
	answer := answer_to(t, shop, "GET /metrics?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
	head, _, body := strings.partition(answer, "\r\n\r\n")
	testing.expect(t, strings.has_prefix(head, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n"), head)
	testing.expect(t, strings.contains(head, fmt.tprintf("Content-Length: %d\r\n", len(body))), head)
	lines := []string{
		"# HELP ice_flows_active Currently active tracked network flows.\n# TYPE ice_flows_active gauge\nice_flows_active 2\n",
		"\nice_flows_total 2\n", "\nice_bytes_out_total 250\n", "\nice_bytes_in_total 1000\n", "\nice_flows_blocked_total 0\n", "\nice_rate_in_bytes_per_sec 0.00\n",
		"# TYPE ice_app_bytes_total counter\n", "\"tool (/usr/bin/tool)\",direction=\"out\"} 250\n",
	}
	for line in lines do testing.expect(t, strings.contains(body, line), line)
	testing.expect(t, strings.contains(answer_to(t, shop, "GET /health HTTP/1.1\r\n\r\n"), "\r\n\r\n{\"status\":\"ok\",\"service\":\"ice\",\"activeFlows\":2,\"eventSubscribers\":0}\n"))
}

@(test)
the_rate_is_what_moved_since_somebody_asked_before :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	m := Metrics{asked_at = 100}
	store_apply(s, flow_make(1, 100))
	store_apply(s, Flow_Moved{1, 101, 50, 1_000})
	n := metrics_count(&m, s, 110)
	testing.expect(t, n.rate_in == 100 && n.rate_out == 5)
	store_apply(s, Flow_Moved{1, 110, 0, 1_000})
	testing.expect_value(t, metrics_count(&m, s, 110.5).rate_in, 100)
	testing.expect_value(t, metrics_count(&m, s, 120).rate_in, 100)
	testing.expect_value(t, metrics_count(&m, s, 130).rate_in, 0)
}

@(test)
a_name_can_not_write_lines_of_its_own :: proc(t: ^testing.T) {
	apps := []Metrics_App{{key = "a", name = "x\"} 1\nice_flows_active 9\\"}}
	text := metrics_text({apps = apps})
	testing.expect(t, strings.contains(text, `{app="x\"} 1ice_flows_active 9\\",direction="in"} 0`), text)
	testing.expect(t, !strings.contains(text, "\nice_flows_active 9"))
}

@(test)
connections_are_told_as_they_begin :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	socket := visit(t, shop, "GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	defer net.close(socket)
	heard, _ := hear(shop, socket, "ice\"}\n\r\n")
	testing.expect(t, strings.contains(heard, "Transfer-Encoding: chunked\r\n") && strings.has_suffix(heard, "\r\n\r\n26\r\n{\"event\":\"connected\",\"service\":\"ice\"}\n\r\n"), heard)
	store_apply(shop.s, flow_make(1, 100, host = "stream-test.example.com"))
	metrics_give(shop.m, shop.s, {1, 77})
	heard, _ = hear(shop, socket, "}\n\r\n")
	size, _, line := strings.partition(heard, "\r\n")
	testing.expect_value(t, size, fmt.tprintf("%x", len(line) - 2))
	j, is_json := json_read(strings.trim_space(line))
	testing.expect(t, is_json && json_has(j, "id") && strings.contains(line, "stream-test.example.com"), line)
}

@(test)
a_page_that_points_its_own_name_here_gets_nothing :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	for host in ([]string{"evil.example", "evil.example:9464", "localhost.evil.example", "127.0.0.1.evil.example", "", "[::1", "a.local"}) {
		for path in ([]string{"/metrics", "/events", "/health"}) {
			answer := answer_to(t, shop, fmt.tprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host))
			testing.expect(t, strings.has_prefix(answer, "HTTP/1.1 403 Forbidden\r\n") && !strings.contains(answer, "ice_"), host)
		}
	}
	testing.expect(t, strings.has_prefix(answer_to(t, shop, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nhost: evil.example\r\n\r\n"), "HTTP/1.1 403"))
	for host in ([]string{"127.0.0.1:9464", "localhost", "LOCALHOST:9464", "localhost.:9464", "[::1]:9464", "host.docker.internal:9464", "ice.localhost"}) {
		testing.expect(t, strings.contains(answer_to(t, shop, fmt.tprintf("GET /metrics HTTP/1.1\r\nHost: %s\r\n\r\n", host)), "ice_flows_active 0"), host)
	}
	testing.expect(t, strings.contains(answer_to(t, shop, "GET /metrics HTTP/1.0\r\n\r\n"), "ice_flows_active 0"))
}

@(test)
a_question_may_come_in_pieces :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	testing.expect(t, strings.contains(answer_to(t, shop, "GET /met", "rics HTTP/1.1\r\nHost: loc", "alhost\r\n\r", "\n"), "ice_flows_active 0"))
	testing.expect(t, strings.has_prefix(answer_to(t, shop, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"), "HTTP/1.1 405 Method Not Allowed\r\n"))
	testing.expect(t, strings.has_prefix(answer_to(t, shop, "GET / HTTP/1.1\r\n\r\n"), "HTTP/1.1 404"))
	testing.expect(t, strings.has_prefix(answer_to(t, shop, "\r\n\r\n"), "HTTP/1.1 405"))
}

@(test)
who_says_nothing_or_never_stops_is_let_go :: proc(t: ^testing.T) {
	shop, ok := shop_open(t, 100 * time.Millisecond)
	if !ok do return
	defer shop_close(shop)
	testing.expect_value(t, answer_to(t, shop, "GET /metrics HTTP/1.1\r\n"), "")
	testing.expect_value(t, answer_to(t, shop, strings.repeat("a", 40_000, context.temp_allocator)), "")
}

@(test)
the_numbers_are_counted_when_somebody_asks :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	metrics_give(shop.m, shop.s, {1})
	testing.expect(t, shop.m.asked_at == 0)
	_ = answer_to(t, shop, "GET /metrics HTTP/1.1\r\n\r\n")
	testing.expect(t, shop.m.asked_at > 0)
}

@(test)
only_so_many_can_read_along :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	sockets: [METRICS_EVENT_READERS_MAX]net.TCP_Socket
	for &socket in sockets {
		socket = visit(t, shop, "GET /events HTTP/1.1\r\n\r\n")
		hear(shop, socket, "connected")
	}
	defer for socket in sockets do net.close(socket)
	answer := answer_to(t, shop, "GET /events HTTP/1.1\r\n\r\n")
	testing.expect(t, strings.has_prefix(answer, "HTTP/1.1 503") && strings.has_suffix(answer, "\r\n\r\nToo many local event subscribers\n"), answer)
}

@(test)
a_reader_that_stops_reading_is_cut_off_and_the_others_go_on :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	defer shop_close(shop)
	stuck := visit(t, shop, "GET /events HTTP/1.1\r\n\r\n")
	defer net.close(stuck)
	reader := visit(t, shop, "GET /events HTTP/1.1\r\n\r\n")
	defer net.close(reader)
	hear(shop, reader, "connected")
	for watch := time.tick_now(); sync.atomic_load(&shop.m.readers) < 2 && time.tick_since(watch) < 5 * time.Second; do time.sleep(time.Millisecond)

	store_apply(shop.s, flow_make(1, 100, host = strings.repeat("long", 2_000, context.temp_allocator)))
	store_apply(shop.s, flow_make(2, 100, host = "the-last.example"))
	batch: [101]u64
	for &id in batch do id = 1
	batch[100] = 2
	rounds := 0
	for sync.atomic_load(&shop.m.readers) == 2 && rounds < 60 {
		metrics_give(shop.m, shop.s, batch[:])
		heard, is_over := hear(shop, reader, "the-last.example")
		if !testing.expect(t, !is_over && strings.contains(heard, "the-last.example")) do break
		free_all(context.temp_allocator)
		rounds += 1
	}
	testing.expect_value(t, sync.atomic_load(&shop.m.readers), 1)
	testing.expectf(t, rounds < 60, "%d rounds", rounds)
}

@(test)
two_can_not_have_one_port_and_the_first_goes_on :: proc(t: ^testing.T) {
	shop, ok := shop_open(t)
	if !ok do return
	second, problem := metrics_open(shop.m.port, 0, proc(m: ^Metrics) {})
	testing.expect(t, second == nil && strings.contains(problem, "Another program already uses port"), problem)
	testing.expect(t, strings.contains(answer_to(t, shop, "GET /metrics HTTP/1.1\r\n\r\n"), "ice_flows_active 0"))
	port := shop.m.port
	shop_close(shop)
	// Off and on again, it has the same port.
	for _ in 0 ..< 3 {
		again := shop_open(t, port = port) or_break
		testing.expect(t, strings.contains(answer_to(t, again, "GET /metrics HTTP/1.1\r\n\r\n"), "ice_flows_active 0"))
		shop_close(again)
	}
}

@(test)
any_question_is_read_without_harm :: proc(t: ^testing.T) {
	samples := []string{"GET /metrics HTTP/1.1\r\nHost: [::1]:9464\r\nAccept: */*\r\n\r\n", "GET /events?a HTTP/1.0\r\nhost: a.localhost.:1\r\n\r\n", "POST / HTTP/1.1\r\n\r\n"}
	for _ in 0 ..< NOISE_ROUNDS {
		bytes := transmute([]u8)strings.clone(rand.choice(samples), context.temp_allocator)
		for _ in 0 ..< rand.int_max(4) do bytes[rand.int_max(len(bytes))] = u8(rand.uint32())
		text := string(bytes[:rand.int_max(len(bytes) + 1)])
		metrics_question(text)
		metrics_is_here(text)
		free_all(context.temp_allocator)
	}
}
