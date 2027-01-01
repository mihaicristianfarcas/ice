package ice

import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

// Stands in for a network card, and notices when it is used after it was closed.
Test_Card :: struct {
	left, waits, closed, used_after: int, // atomic
	more: sync.Sema,
	fails, is_freed: bool,
	bytes: [60]u8,
}

test_card :: proc(c: ^Test_Card) -> Capture_Card {
	use :: proc(data: rawptr) -> ^Test_Card {
		c := (^Test_Card)(data)
		if sync.atomic_load(&c.closed) > 0 do sync.atomic_add(&c.used_after, 1)
		return c
	}
	return {
		data = c, link = LINK_ETHERNET,
		next = proc(data: rawptr, packet: ^Captured) -> Capture_Read {
			c := use(data)
			if c.fails do return .Failed
			if sync.atomic_load(&c.left) == 0 do return .None
			sync.atomic_sub(&c.left, 1)
			packet^ = {at = 1, size = 60, link = LINK_ETHERNET, bytes = c.bytes[:]}
			return .Packet
		},
		waits = proc(data: rawptr, longest: time.Duration) -> bool {
			c := use(data)
			sync.atomic_add(&c.waits, 1)
			return sync.sema_wait_with_timeout(&c.more, longest) && sync.atomic_load(&c.left) > 0
		},
		rings = proc(data: rawptr) { sync.sema_post(&(^Test_Card)(data).more) },
		lost = proc(data: rawptr) -> u64 { use(data); return 3 },
		tunes = proc(data: rawptr, channel: int) -> string { use(data); return "" },
		wrong = proc(data: rawptr) -> string { return "the network is gone" },
		closes = proc(data: rawptr) -> string { sync.atomic_add(&use(data).closed, 1); return "" },
		frees = proc(data: rawptr) { (^Test_Card)(data).is_freed = true },
	}
}

Test_Log :: struct {
	mutex:      sync.Mutex,
	packets, statuses, channels: int,
	bytes:      int,
	last:       Capture_Status, // `problem` is owned
	pids:       int,
}

test_outlet :: proc(log: ^Test_Log) -> Capture_Outlet {
	return {
		data = log,
		gives = proc(data: rawptr, packets: []Captured) {
			log := (^Test_Log)(data)
			sync.guard(&log.mutex)
			log.packets += len(packets)
			for p in packets { log.bytes += len(p.bytes); if p.pid != 0 do log.pids += 1 }
		},
		tells = proc(data: rawptr, status: Capture_Status) {
			log := (^Test_Log)(data)
			sync.guard(&log.mutex)
			log.statuses += 1
			log.channels = max(log.channels, status.channel)
			log.last = status
			log.last.network, log.last.problem = "", status.problem != "" ? "Capture error: the network is gone" == status.problem ? "gone" : "other" : ""
		},
	}
}

@(test)
stopping_hands_over_everything_and_closes_the_card_once :: proc(t: ^testing.T) {
	log: Test_Log
	card := Test_Card{left = 1_000}
	c := capture_begin(test_card(&card), "test0", 0, false, test_outlet(&log))
	for _ in 0 ..< 1_000 { // a card has no event for having nothing left
		if sync.atomic_load(&card.left) == 0 do break
		time.sleep(2 * time.Millisecond)
	}
	capture_lost(c, 5)
	began := time.tick_now()
	capture_stop(c)
	testing.expect(t, time.tick_since(began) < time.Second) // it doesn't sit out the time it would have waited
	testing.expect(t, log.packets == 1_000 && log.bytes == 60_000)
	testing.expect(t, card.closed == 1 && card.used_after == 0 && card.is_freed)
	testing.expect(t, !log.last.is_running && log.last.seen == 1_000 && log.last.lost == 8)
	capture_stop(nil)
}

@(test)
a_network_where_nothing_happens_wakes_nobody :: proc(t: ^testing.T) {
	log: Test_Log
	card: Test_Card
	c := capture_begin(test_card(&card), "test0", 0, false, test_outlet(&log))
	time.sleep(100 * time.Millisecond)
	for count in ([]int{1, 2}) {
		sync.atomic_add(&card.left, count)
		sync.sema_post(&card.more)
		time.sleep(20 * time.Millisecond)
	}
	time.sleep(1_500 * time.Millisecond)
	waits := sync.atomic_load(&card.waits)
	time.sleep(700 * time.Millisecond)
	testing.expect(t, sync.atomic_load(&card.waits) <= waits + 1, "it woke up for nothing")
	testing.expectf(t, waits <= 9, "%d", waits)
	{
		sync.guard(&log.mutex)
		testing.expect(t, log.packets == 3 && log.last.seen == 3)
	}
	capture_stop(c)
	testing.expect(t, card.closed == 1 && card.used_after == 0)
}

@(test)
starting_and_stopping_over_and_over_never_touches_a_closed_card :: proc(t: ^testing.T) {
	for i in 0 ..< 200 {
		log: Test_Log
		card := Test_Card{left = i % 5}
		capture_stop(capture_begin(test_card(&card), "test0", 0, false, test_outlet(&log)))
		testing.expect(t, card.closed == 1 && card.used_after == 0 && !log.last.is_running && log.last.seen == u64(log.packets))
	}
}

@(test)
a_recording_that_breaks_off_says_why :: proc(t: ^testing.T) {
	log: Test_Log
	card := Test_Card{fails = true}
	c := capture_begin(test_card(&card), "test0", 0, false, test_outlet(&log))
	for _ in 0 ..< 1_000 {
		if sync.atomic_load(&card.closed) > 0 do break
		time.sleep(2 * time.Millisecond)
	}
	testing.expect_value(t, sync.atomic_load(&card.closed), 1) // before anybody stopped it
	capture_stop(c)
	testing.expect(t, card.closed == 1 && !log.last.is_running && log.last.problem == "gone")
}

@(test)
all_channels_get_their_turn :: proc(t: ^testing.T) {
	log: Test_Log
	card: Test_Card
	c := capture_begin(test_card(&card), "test0", 0, true, test_outlet(&log))
	time.sleep(1_100 * time.Millisecond)
	capture_stop(c)
	testing.expectf(t, log.channels >= 2 && log.channels <= 5, "%d", log.channels)
	testing.expect(t, log.last.channel == 0 && card.used_after == 0)
}

@(test)
packets_get_the_program_that_the_list_of_connections_knows :: proc(t: ^testing.T) {
	log: Test_Log
	outlet := test_outlet(&log)
	outlet.knows = proc(data: rawptr, transport: Transport, local, remote: Address, local_port, remote_port: u16) -> (i32, string) {
		return local_port == 50_000 && transport == .TCP ? 42 : 0, "curl"
	}
	card := Test_Card{left = 3}
	said := test_tcp({192, 168, 1, 4}, {93, 184, 216, 34}, 50_000, 80, 1, 0x18, "GET / ")
	testing.expect_value(t, copy(card.bytes[:], said), len(card.bytes))
	c := capture_begin(test_card(&card), "test0", 0, false, outlet)
	for _ in 0 ..< 1_000 {
		if sync.atomic_load(&card.left) == 0 do break
		time.sleep(2 * time.Millisecond)
	}
	capture_stop(c)
	testing.expect(t, log.packets == 3 && log.pids == 3)
}

// ── Filters for a recording ──

@(test)
a_filter_for_a_recording_is_checked_before_it_starts :: proc(t: ^testing.T) {
	if pcap_library() == nil do return
	testing.expect_value(t, capture_filter_problem("tcp port 443 or udp port 53"), "")
	testing.expect_value(t, capture_filter_problem("  "), "")
	testing.expect(t, capture_filter_problem("definitely not valid bpf @@@") != "")
	testing.expect(t, capture_filter_problem("tcp port") != "")
	testing.expect_value(t, capture_filter_problem("wlan type mgt subtype beacon", true), "")
	testing.expect_value(t, capture_filter_problem("ether host 00:00:5e:00:53:24 and not (src net 10.0.0.0/8 or ip6 host 2001:db8::1)"), "")
	testing.expect_value(t, capture_filter_problem("tcp[tcpflags] & (tcp-syn|tcp-fin) != 0 and port https"), "")
	testing.expect_value(t, capture_filter_problem(strings.repeat("tcp or ", 5_000, context.temp_allocator)), "This filter is too long")
}

// Looking one up would tell the name server.
@(test)
a_name_in_a_filter_is_never_looked_up :: proc(t: ^testing.T) {
	for filter in ([]string{"host example.com", "tcp and (dst www.example.com or port 80)", "src host mybox", "host 10.0.0.1 or example.com"}) {
		testing.expectf(t, strings.has_prefix(capture_filter_problem(filter), "Write an address instead of "), "%s", filter)
	}
	log: Test_Log
	c, problem := capture_start({filter = "host example.com"}, test_outlet(&log))
	testing.expect(t, c == nil && problem != "")
}

@(private = "file")
scoped :: proc(to := "203.0.113.9", host := "shop.example", port := u16(443), from := u16(50_123), transport := Transport.TCP, is_inbound := false, state := Flow_State.Closed) -> ^Flow {
	f := new(Flow, context.temp_allocator)
	f.remote, _ = address_parse(to)
	f.host, f.remote_port, f.local_port, f.transport, f.is_inbound, f.state = host, port, from, transport, is_inbound, state
	return f
}

@(private = "file")
is_fine :: proc(filter: string) -> bool { return pcap_library() == nil || capture_filter_problem(filter) == "" }

@(test)
an_open_connection_is_recorded_alone :: proc(t: ^testing.T) {
	filter := capture_filter_for(scoped(state = .Active), {scoped("203.0.113.10")})
	testing.expect_value(t, filter, "tcp and host 203.0.113.9 and port 443 and port 50123")
	testing.expect(t, is_fine(filter))
}

@(test)
after_one_that_is_over_the_next_is_recorded_at_any_address_of_the_site :: proc(t: ^testing.T) {
	others := []^Flow{scoped("2001:db8::7", transport = .UDP), scoped(), scoped("198.51.100.4", "other.example"), scoped("203.0.113.10")}
	filter := capture_filter_for(scoped(), others)
	testing.expect_value(t, filter, "(host 203.0.113.9 or host 2001:db8::7 or host 203.0.113.10) and port 443")
	testing.expect(t, is_fine(filter))
	testing.expect_value(t, capture_filter_for(scoped(host = ""), others), "host 203.0.113.9 and port 443")
	// Any number of addresses still fits.
	many := make([]^Flow, 5_000, context.temp_allocator)
	for &f, i in many { f = scoped(); f.remote = address_v4(203, 0, u8(i >> 8), u8(i)) }
	filter = capture_filter_for(scoped(), many)
	testing.expect_value(t, strings.count(filter, "host "), 24)
	testing.expect(t, is_fine(filter))
}

@(test)
whoever_connected_to_this_computer_comes_back_from_another_port :: proc(t: ^testing.T) {
	testing.expect_value(t, capture_filter_for(scoped(port = 61_000, from = 8_080, is_inbound = true), nil), "host 203.0.113.9 and port 8080")
	testing.expect_value(t, capture_filter_for(scoped("not an address"), nil), "port 443")
	testing.expect_value(t, capture_filter_for(scoped("", port = 0, from = 0), nil), "")
}

@(test)
sent_and_received_stay_right_at_another_address :: proc(t: ^testing.T) {
	udp :: proc(from, to: u16) -> ^Packet_Row { return test_row(test_udp({10, 0, 0, 1}, {10, 0, 0, 2}, from, to, {0xff})) }
	testing.expect(t, packet_is_received(&udp(443, 50_999).layers, scoped()))
	testing.expect(t, !packet_is_received(&udp(50_999, 443).layers, scoped()))
	incoming := scoped(port = 61_000, from = 8_080, is_inbound = true)
	testing.expect(t, packet_is_received(&udp(61_001, 8_080).layers, incoming))
	testing.expect(t, !packet_is_received(&udp(8_080, 61_001).layers, incoming))
}

// ── The real thing ──

// On a Mac nobody but the system may listen, so there it says that. As root on Linux it records.
@(test)
a_recording_starts_or_says_in_words_why_not :: proc(t: ^testing.T) {
	log: Test_Log
	c, problem := capture_start({filter = "udp port 9"}, test_outlet(&log))
	testing.expect(t, (c == nil) == (problem != ""))
	if c == nil {
		testing.expectf(t, strings.has_prefix(problem, "Ice ") || strings.has_prefix(problem, "There is no network"), "%q", problem)
		testing.expect(t, log.statuses == 0)
	}
	capture_stop(c)
	c, problem = capture_start({network = "no such network"}, test_outlet(&log))
	testing.expect(t, c == nil && (problem == "There is no network called no such network." || strings.has_prefix(problem, "Ice needs ")))
	for n in capture_networks() do testing.expect(t, n.name != "" && n.words != "")
	if ODIN_OS == .Linux && os.get_env("ICE_TEST_CAPTURE", context.temp_allocator) != "" do record_for_real(t)
}

// With root, in a network namespace of its own where only the loopback is up:
// ip netns exec ice-packets env ICE_TEST_CAPTURE=1 the tests
@(private = "file")
record_for_real :: proc(t: ^testing.T) {
	for network in ([]string{"lo", ""}) {
		p := packets_make(0)
		defer packets_free(p)
		outlet := packets_outlet(p)
		outlet.knows = proc(data: rawptr, transport: Transport, local, remote: Address, local_port, remote_port: u16) -> (i32, string) {
			return remote_port == 50_505 ? 42 : 0, "sender"
		}
		c, problem := capture_start({network = network, filter = "udp port 50505"}, outlet)
		testing.expect_value(t, problem, "")
		if c == nil do return
		time.sleep(300 * time.Millisecond) // on a quiet network
		socket, err := net.make_unbound_udp_socket(.IP4)
		testing.expect(t, err == nil)
		for i in 0 ..< 1_000 {
			net.send_udp(socket, {u8(i), u8(i >> 8), 'h', 'i'}, {net.IP4_Loopback, 50_505})
			net.send_udp(socket, {1}, {net.IP4_Loopback, 50_506}) // not asked for
		}
		net.close(socket)
		time.sleep(300 * time.Millisecond)
		began := time.tick_now()
		capture_stop(c)
		testing.expect(t, time.tick_since(began) < 500 * time.Millisecond)
		for packets_work(p) || len(p.jobs) > 0 do time.sleep(time.Millisecond)
		// The loopback has each of them once, whoever listens.
		testing.expectf(t, packets_count(p) == 1_000 && p.status.seen == 1_000 && p.status.lost == 0, "%d of 1000, %d lost", packets_count(p), p.status.lost)
		for i in 0 ..< packets_count(p) {
			row := packets_row(p, u64(i + 1))
			said := part_bytes(row.bytes, row.layers.payload)
			is_right := len(said) == 4 && said[0] == u8(i) && said[1] == u8(i >> 8) && row.summary.to == "127.0.0.1:50505" && row.pid == 42 && row.program == "sender"
			testing.expectf(t, is_right, "%d: %v %v", i, said, row.packet)
			if !is_right do break
			if network == "" do testing.expect_value(t, row.network, "lo")
		}
		// And a quiet one ends at once.
		c, problem = capture_start({network = network}, outlet)
		time.sleep(100 * time.Millisecond)
		began = time.tick_now()
		capture_stop(c)
		testing.expect(t, time.tick_since(began) < 500 * time.Millisecond)
	}
	testing.expect(t, capture_filter_problem("host 10.0.0.1") == "")
	_, problem := capture_start({network = "lo", is_monitor = true}, {})
	testing.expect_value(t, problem, "Only Wi-Fi can listen to other networks, and lo isn’t that.")
}
