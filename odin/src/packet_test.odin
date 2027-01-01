package ice

import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"

// Packets for the tests of everything that has to do with them. They live until the end of a test.

@(private = "file")
BASE := []u8{0, 0, 0x5e, 0, 0x53, 0x24} // made for examples

test_radio :: proc(frequency: u16, signal: i8, flags: u8) -> [dynamic]u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0, 0, 23, 0, 0x2f, 0, 0, 0)
	append(&b, 0x07, 0xc4, 0xb7, 0x20, 0, 0, 0, 0)
	append(&b, flags, 2, u8(frequency), u8(frequency >> 8), 0xa0, 0, transmute(u8)signal)
	return b
}

test_beacon :: proc() -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	append(&b, ..BASE)
	append(&b, ..BASE)
	append(&b, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0, 0x11, 0x04, 0, 7)
	append(&b, "TestNet")
	append(&b, 1, 4, 0x82, 0x84, 0x8b, 0x96, 3, 1, 6)
	append(&b, 48, 22, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 2, 0, 0, 0x0f, 0xac, 2, 0, 0x0f, 0xac, 8)
	return b[:]
}

@(private = "file")
test_ip :: proc(b: ^[dynamic]u8, protocol: u8, from, to: [4]u8, size: int) {
	at, total := len(b), 20 + size
	append(b, 0x45, 0, u8(total >> 8), u8(total), 0x12, 0x34, 0x40, 0, 64, protocol, 0, 0)
	from, to := from, to
	append(b, ..from[:])
	append(b, ..to[:])
	sum := internet_checksum(b[at:])
	b[at + 10], b[at + 11] = u8(sum >> 8), u8(sum)
}

test_tcp :: proc(from, to: [4]u8, from_port, to_port: u16, sequence: u32, flags: u8, body: string, link := i32(LINK_ETHERNET)) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	if link == LINK_ETHERNET {
		append(&b, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
		append(&b, ..BASE)
		append(&b, 8, 0)
	}
	test_ip(&b, 6, from, to, 20 + len(body))
	append(&b, u8(from_port >> 8), u8(from_port), u8(to_port >> 8), u8(to_port))
	append(&b, u8(sequence >> 24), u8(sequence >> 16), u8(sequence >> 8), u8(sequence), 0, 0, 0, 1, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0)
	append(&b, body)
	return b[:]
}

test_udp :: proc(from, to: [4]u8, from_port, to_port: u16, body: []u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
	append(&b, ..BASE)
	append(&b, 8, 0)
	test_ip(&b, 17, from, to, 8 + len(body))
	size := 8 + len(body)
	append(&b, u8(from_port >> 8), u8(from_port), u8(to_port >> 8), u8(to_port), u8(size >> 8), u8(size), 0, 0)
	append(&b, ..body)
	return b[:]
}

// "GET / HTTP/1.1" with TCP options, on a virtual network if `vlan` isn't 0.
test_web :: proc(vlan := u16(0)) -> []u8 {
	BODY :: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
	append(&b, ..BASE)
	if vlan != 0 do append(&b, 0x81, 0, u8(vlan >> 8) & 0x0f, u8(vlan))
	append(&b, 8, 0)
	test_ip(&b, 6, {192, 168, 1, 4}, {93, 184, 216, 34}, 28 + len(BODY))
	append(&b, 0xc3, 0x50, 0, 0x50, 0, 0, 3, 0xe8, 0, 0, 7, 0xd0, 0x70, 0x18, 8, 0, 0, 0, 0, 0, 2, 4, 5, 0xb4, 3, 3, 7, 1)
	append(&b, BODY)
	return b[:]
}

test_pktap :: proc(inner: []u8) -> []u8 {
	b := make([dynamic]u8, 108, context.temp_allocator)
	b[0], b[4], b[8], b[36], b[52], b[53] = 108, 1, 1, 2, 0x39, 5
	copy(b[12:], "en0")
	copy(b[56:], "curl")
	append(&b, ..inner)
	return b[:]
}

test_row :: proc(bytes: []u8, link := i32(LINK_ETHERNET), number := u64(1)) -> ^Packet_Row {
	row := new(Packet_Row, context.temp_allocator)
	row.packet = {number = number, at = f64(number), size = len(bytes), link = link, bytes = bytes}
	row.layers = packet_take_apart(bytes, link)
	row.summary = packet_summary(&row.layers, &row.packet)
	return row
}

@(private = "file")
section_of :: proc(sections: []Packet_Section, id: string) -> (s: Packet_Section, ok: bool) {
	for each in sections do if each.id == id do return each, true
	return
}

@(test)
what_the_radio_says_is_read_at_its_right_places :: proc(t: ^testing.T) {
	b := test_radio(2437, -42, RADIO_CHECKSUM_AT_END)
	r, ok := radio_parse(b[:], 0, len(b))
	testing.expect(t, ok)
	testing.expect_value(t, r.at, Packet_Part{0, 23})
	testing.expect_value(t, r.clock, u64(0x20b7c407))
	testing.expect_value(t, r.rate, 2)
	testing.expect_value(t, r.frequency, 2437)
	testing.expect_value(t, r.channel_flags, 0xa0)
	testing.expect_value(t, r.signal, -42)
	testing.expect(t, r.flags & RADIO_CHECKSUM_AT_END != 0)
}

@(test)
a_beacon_says_its_name_its_channel_and_how_it_is_protected :: proc(t: ^testing.T) {
	b := test_radio(2437, -42, 0)
	append(&b, ..test_beacon())
	row := test_row(b[:], LINK_RADIOTAP)
	defer packet_layers_free(&row.layers)
	w, is_wifi := row.layers.wifi.?
	m, is_management := row.layers.management.?
	testing.expect(t, is_wifi && is_management && w.type == .Management && w.subtype == WIFI_BEACON)
	base, _ := wifi_station(w)
	testing.expect(t, slice.equal(base[:], BASE))
	e := wifi_elements(part_bytes(row.bytes, m.elements))
	testing.expect_value(t, wifi_name(&e), "TestNet")
	testing.expect_value(t, e.channel, 6)
	testing.expect_value(t, wifi_security(&e, true), "WPA2/WPA3-Personal (CCMP-128)")
	testing.expect_value(t, wifi_frequency(6, 2437), 2437)
	testing.expect_value(t, wifi_channel(2437), 6)
	testing.expect_value(t, row.summary.kind, "802.11")
	testing.expectf(t, strings.contains(row.summary.info, "SSID=TestNet ch=6"), "%q", row.summary.info)
	testing.expect_value(t, words_packet(&row.layers, row.bytes), strings.concatenate({wifi_kind_words(w), " for TestNet"}, context.temp_allocator))
}

@(test)
a_frame_that_was_damaged_in_the_air_says_so_and_its_checksum_is_no_content :: proc(t: ^testing.T) {
	b := test_radio(2412, -80, RADIO_CHECKSUM_AT_END | RADIO_DAMAGED)
	append(&b, ..test_beacon())
	append(&b, 0xde, 0xad, 0xbe, 0xef)
	row := test_row(b[:], LINK_RADIOTAP)
	defer packet_layers_free(&row.layers)
	testing.expect(t, int(row.layers.payload.to) <= len(b) - 4)
	testing.expect(t, packet_is_damaged(&row.layers) && row.summary.is_damaged)
	testing.expect(t, strings.has_prefix(row.summary.info, "[bad FCS]"))
}

@(test)
a_network_without_a_name_or_a_key_is_called_that :: proc(t: ^testing.T) {
	hidden := wifi_elements({0, 3, 0, 0, 0})
	testing.expect_value(t, wifi_name(&hidden), "")
	none: Wifi_Elements
	testing.expect_value(t, wifi_security(&none, false), "Open")
	testing.expect_value(t, wifi_security(&none, true), "WEP")
}

@(test)
a_request_is_read_through_every_layer :: proc(t: ^testing.T) {
	row := test_row(test_web(100))
	defer packet_layers_free(&row.layers)
	l := &row.layers
	e, _ := l.ethernet.?
	testing.expect(t, e.vlan == 100 && e.has_vlan && e.type == 0x0800)
	ip, _ := l.network.(Ipv4_Layer)
	testing.expect(t, ip.is_right && ip.ttl == 64 && ip.flags == 2)
	testing.expect_value(t, address_text(ip.from), "192.168.1.4")
	testing.expect_value(t, address_text(ip.to), "93.184.216.34")
	tcp, _ := l.transport.(Tcp_Layer)
	testing.expect(t, tcp.from_port == 50_000 && tcp.to_port == 80 && tcp.flags == TCP_PSH | TCP_ACK && l.is_web)
	testing.expect_value(t, row.summary.kind, "HTTP")
	testing.expect_value(t, row.summary.info, "GET / HTTP/1.1")
	testing.expect_value(t, row.summary.to, "93.184.216.34:80")

	sections := packet_sections(l, &row.packet)
	for id in ([]string{"ethernet", "ipv4", "tcp"}) {
		s, is_there := section_of(sections, id)
		testing.expectf(t, is_there && s.has_bytes && len(s.fields) > 3, "%s", id)
	}
	s, _ := section_of(sections, "tcp")
	options := ""
	for f in s.fields do if strings.contains(f.value, "MSS") do options = f.value
	testing.expectf(t, strings.contains(options, "MSS = 1460") && strings.contains(options, "Window scale = 7 (×128)"), "%q", options)
	testing.expect_value(t, s.at.to - s.at.from, 28)
	s, _ = section_of(sections, "ipv4")
	is_valid := false
	for f in s.fields do if f.badge == .Valid && strings.has_suffix(f.value, "[valid]") && strings.has_prefix(f.value, "0x") do is_valid = len(f.value) == len("0x1234 [valid]")
	testing.expect(t, is_valid)
	// The bytes, sixteen to a line.
	testing.expect_value(t, hex_row_count(row.bytes), (len(row.bytes) + 15) / 16)
	last := hex_row(row.bytes, hex_row_count(row.bytes) - 1)
	testing.expect(t, last.offset % 16 == 0 && last.offset + len(last.bytes) == len(row.bytes))
	testing.expect_value(t, ascii_text({'a', 0, '\n', 0xff, 'b'}), "a.\n.b")
}

@(test)
data_over_open_wifi_is_read_like_any_other :: proc(t: ^testing.T) {
	b := test_radio(2412, -50, 0)
	append(&b, 8, 1, 0, 0)
	append(&b, ..BASE)
	append(&b, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0, 0)
	append(&b, 0xaa, 0xaa, 3, 0, 0, 0, 8, 0)
	append(&b, ..test_web()[14:])
	row := test_row(b[:], LINK_RADIOTAP)
	defer packet_layers_free(&row.layers)
	w, _ := row.layers.wifi.?
	to, _ := wifi_destination(w)
	testing.expect(t, w.type == .Data && to == {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	testing.expect(t, row.layers.llc != nil && row.layers.is_web)
}

@(test)
other_kinds_of_packets_say_what_they_are :: proc(t: ^testing.T) {
	arp := make([dynamic]u8, context.temp_allocator)
	append(&arp, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	append(&arp, ..BASE)
	append(&arp, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	append(&arp, ..BASE)
	append(&arp, 192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1)
	row := test_row(arp[:])
	testing.expect_value(t, row.summary.kind, "ARP")
	testing.expect_value(t, row.summary.info, "Who has 192.168.1.1? Tell 192.168.1.10")

	echo := []u8 {
		30, 0, 0, 0, 0x60, 0, 0, 1, 0, 0x10, 0, 64,
		0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
		58, 0, 0, 0, 0, 0, 0, 0, 128, 0, 0x12, 0x34, 0, 1, 0, 1,
	}
	row = test_row(echo, LINK_NULL)
	v6, _ := row.layers.network.(Ipv6_Layer)
	testing.expect_value(t, address_text(v6.from), "2001:db8::1")
	testing.expect_value(t, address_text(v6.to), "2001:db8::2")
	testing.expect(t, v6.extension_count == 1 && v6.extensions[0] == 0 && v6.protocol == 58)
	testing.expect_value(t, row.summary.kind, "ICMPv6")
	testing.expect(t, strings.contains(row.summary.info, "Echo request"))

	quic := test_udp({10, 0, 0, 2}, {1, 1, 1, 1}, 49_153, 443, {0xc0, 0, 0, 0, 1, 4, 0xaa, 0xbb, 0xcc, 0xdd, 2, 0x11, 0x22, 0, 0, 0})
	row = test_row(quic[14:], LINK_RAW)
	defer packet_layers_free(&row.layers)
	q, is_quic := row.layers.quic.?
	testing.expect(t, is_quic && q.kind == .Initial && q.version == 1)
	testing.expect_value(t, row.summary.kind, "QUIC")
	testing.expect_value(t, row.summary.info, "Initial v0x00000001 DCID=aabbccdd")
}

// The full readers for these are another part. Whatever they return, a packet has a line, and with them it says more.
@(test)
lookups_and_greetings_are_named_when_they_can_be_read :: proc(t: ^testing.T) {
	answer := []u8{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 34}
	b := test_udp({8, 8, 8, 8}, {192, 168, 1, 10}, 53, 50_000, answer)
	b[24], b[25] = 0xde, 0xad
	row := test_row(b)
	defer packet_layers_free(&row.layers)
	ip, _ := row.layers.network.(Ipv4_Layer)
	testing.expect(t, !ip.is_right)
	if row.layers.lookup != nil {
		testing.expect_value(t, row.summary.kind, "DNS")
		testing.expect(t, strings.contains(row.summary.info, "example.com") && strings.contains(row.summary.info, "93.184.216.34"))
	} else do testing.expect_value(t, row.summary.kind, "UDP")

	host := "ice.example.org"
	hello := make([dynamic]u8, context.temp_allocator)
	n := u8(len(host))
	append(&hello, 0x16, 3, 1, 0, 43 + 4 + 2 + n + 9, 1, 0, 0, 43 + 2 + n + 9, 3, 3)
	for _ in 0 ..< 32 do append(&hello, 0xab)
	append(&hello, 0, 0, 2, 0x13, 1, 1, 0, 0, n + 9, 0, 0, 0, n + 5, 0, n + 3, 0, 0, n)
	append(&hello, host)
	tls := test_row(test_tcp({192, 168, 1, 10}, {1, 1, 1, 1}, 50_001, 443, 1, TCP_PSH | TCP_ACK, string(hello[:])))
	defer packet_layers_free(&tls.layers)
	testing.expect_value(t, tls.summary.kind, "TLS")
	testing.expectf(t, strings.contains(tls.summary.info, "SNI=ice.example.org"), "%q", tls.summary.info)
}

@(test)
macos_says_whose_a_packet_is :: proc(t: ^testing.T) {
	row := test_row(test_pktap(test_web()), LINK_PKTAP)
	defer packet_layers_free(&row.layers)
	p, _ := row.layers.pktap.?
	testing.expect_value(t, string(part_bytes(row.bytes, p.network))[:3], "en0")
	testing.expect(t, p.direction == .Out && p.pid == 1337 && row.layers.is_web)
	testing.expect_value(t, row.summary.program, "curl (1337)")
}

@(test)
a_card_is_known_by_its_maker :: proc(t: ^testing.T) {
	_, long := maker_of({0x18, 0xd6, 0xc7, 0, 0, 1})
	testing.expectf(t, strings.contains(strings.to_lower(long, context.temp_allocator), "tp-link"), "%q", long)
	_, long = maker_of({0xf2, 0, 0, 0, 0, 1})
	testing.expect_value(t, long, "Locally administered (randomized)")
	short, _ := maker_of({0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	testing.expect_value(t, short, "Broadcast")
	short, _ = maker_of({1, 0, 0x5e, 0, 0, 0xfb})
	testing.expect_value(t, short, "Multicast")
}

// ── Choosing ──

@(private = "file")
chooses :: proc(t: ^testing.T, question: string, row: ^Packet_Row, at := #caller_location) -> bool {
	f, problem := packet_filter_compile(question)
	defer packet_filter_free(&f)
	testing.expectf(t, problem == "", "%s: %s", question, problem, loc = at)
	return packet_filter_matches(&f, row)
}

@(private = "file")
two_rows :: proc() -> (tls, dns: ^Packet_Row) {
	tls = test_row(test_tcp({192, 168, 0, 10}, {140, 82, 121, 6}, 54_321, 443, 1, TCP_PSH | TCP_ACK, ""))
	tls.layers.hello = new_clone(Hello{name = "api.github.com", version = "TLS 1.3", ja4 = "t13d1516h2_abc_def"}, context.temp_allocator)
	tls.layers.hello.protocols = slice.clone([]string{"h2"}, context.temp_allocator)
	tls.pid, tls.program, tls.size = 4242, "gh", 254
	tls.summary = packet_summary(&tls.layers, &tls.packet)
	dns = test_row(test_udp({192, 168, 0, 10}, {1, 1, 1, 1}, 51_111, 53, {0, 0, 0, 0}))
	dns.layers.lookup = new_clone(Name_Question{name = "example.com", kind = "A"}, context.temp_allocator)
	dns.size = 82
	dns.summary = packet_summary(&dns.layers, &dns.packet)
	return
}

@(test)
a_question_chooses_the_packets_it_means :: proc(t: ^testing.T) {
	tls, dns := two_rows()
	Case :: struct { question: string, tls, dns: bool }
	for c in ([]Case {
		{"tls.sni contains github && tcp.port == 443 && frame.len > 200", true, false},
		{"(dns or quic) and !tcp", false, true},
		{"proc.name == gh and proc.pid == 4242", true, false},
		{"example.com", false, true}, // no question, so it is searched for
		{"GITHUB", true, false},
		{"\"Query A\"", false, true},
		{"", true, true},
		{"tcp.port != 443", true, true}, // one of the two ports is another one, and the other packet has none
		{"ip.dst == 1.1.1.1", false, true},
		{"ip.addr == 192.168.0.10", true, true},
		{"ip.src != 192.168.0.10", false, false},
		{"tls.alpn == H2 and tls.ja4 contains t13d", true, false},
		{"tls.version >= \"TLS 1.2\"", true, false},
		{"udp.dstport <= 53", false, true},
		{"tcp.psh and not tcp.syn", true, false},
		{"tcp.syn == 0", true, false},
		{"dns.qry.name contains EXAMPLE", false, true},
		{"proto == dns or info contains github", true, true},
		{"ip.proto == 17", false, true},
		{"not (tcp or udp)", false, false},
	}) {
		testing.expectf(t, chooses(t, c.question, tls) == c.tls, "%s, first", c.question)
		testing.expectf(t, chooses(t, c.question, dns) == c.dns, "%s, second", c.question)
	}
}

@(test)
a_question_that_makes_no_sense_says_why :: proc(t: ^testing.T) {
	for c in ([][2]string {
		{"tcp.port ==", "Missing value after operator for 'tcp.port'"},
		{"(dns && udp", "Missing closing ')'"},
		{"tcp = 1", "Write == instead of ="},
		{"tcp & udp", "Write && instead of &"},
		{"tcp | udp", "Write || instead of |"},
		{"tcp &&", "Expected expression"},
		{"dns udp", ""},
	}) {
		f, problem := packet_filter_compile(c[0])
		if c[1] != "" do testing.expect_value(t, problem, c[1])
		testing.expectf(t, problem != "" && f.kind == .Everything, "%s", c[0])
		packet_filter_free(&f)
	}
	// Nobody types that, but anybody can paste it.
	for part in ([]string{"(", "!", "tcp and ", "tcp || (", "not "}) {
		f, problem := packet_filter_compile(strings.repeat(part, 100_000, context.temp_allocator))
		testing.expect_value(t, problem, "This filter is too long")
		packet_filter_free(&f)
	}
}

// ── Following ──

@(private = "file")
stream_rows :: proc() -> []^Packet_Row {
	me, there := [4]u8{192, 168, 0, 10}, [4]u8{93, 184, 216, 34}
	rows := make([dynamic]^Packet_Row, context.temp_allocator)
	SAID :: "GET / HTTP/1.1\r\n\r\n"
	append(&rows, test_row(test_tcp(me, there, 55_000, 80, 100, TCP_SYN, ""), number = 1))
	append(&rows, test_row(test_tcp(me, there, 55_000, 80, 101, TCP_PSH | TCP_ACK, SAID), number = 2))
	append(&rows, test_row(test_tcp(me, there, 55_000, 80, 101, TCP_PSH | TCP_ACK, SAID), number = 3)) // again
	append(&rows, test_row(test_tcp(me, {1, 1, 1, 1}, 55_000, 80, 101, TCP_PSH | TCP_ACK, "somebody else"), number = 4))
	append(&rows, test_row(test_tcp(there, me, 80, 55_000, 499, TCP_SYN | TCP_ACK, ""), number = 5))
	append(&rows, test_row(test_tcp(there, me, 80, 55_000, 520, TCP_PSH | TCP_ACK, "hi"), number = 6)) // too early
	append(&rows, test_row(test_tcp(there, me, 80, 55_000, 500, TCP_PSH | TCP_ACK, "HTTP/1.1 200 OK\r\n\r\n\n"), number = 7))
	return rows[:]
}

@(test)
a_conversation_has_every_byte_once_and_in_order :: proc(t: ^testing.T) {
	rows := stream_rows()
	defer for r in rows do packet_layers_free(&r.layers)
	for target in ([]int{1, 6}) { // from whichever side
		c := conversation_make(rows[target], rows)
		defer conversation_free(c)
		testing.expect_value(t, packet_end_text(c.client, c.client_port), "192.168.0.10:55000")
		testing.expect_value(t, packet_end_text(c.server, c.server_port), "93.184.216.34:80")
		testing.expect(t, c.transport == .TCP && c.packets == 6 && c.left_out == 0 && len(c.turns) == 2)
		if len(c.turns) != 2 do return
		testing.expect(t, c.turns[0].is_client && !c.turns[1].is_client)
		testing.expect_value(t, string(c.turns[0].bytes[:]), "GET / HTTP/1.1\r\n\r\n")
		testing.expect_value(t, string(c.turns[1].bytes[:]), "HTTP/1.1 200 OK\r\n\r\n\nhi")
	}
}

@(test)
a_conversation_goes_on_after_what_was_never_captured_and_has_an_end :: proc(t: ^testing.T) {
	me, there := [4]u8{10, 0, 0, 1}, [4]u8{10, 0, 0, 2}
	rows := make([dynamic]^Packet_Row, context.temp_allocator)
	append(&rows, test_row(test_tcp(me, there, 55_000, 80, 0xffff_fffe, TCP_ACK, "abc")))
	append(&rows, test_row(test_tcp(me, there, 55_000, 80, 100, TCP_ACK, "later")))
	big := strings.repeat("x", 60_000, context.temp_allocator)
	for i in 0 ..< 40 do append(&rows, test_row(test_tcp(me, there, 55_000, 80, 105 + u32(i) * 60_000, TCP_ACK, big)))
	c := conversation_make(rows[0], rows[:])
	defer conversation_free(c)
	testing.expect(t, strings.has_prefix(string(c.turns[0].bytes[:]), "abclaterxxx"))
	testing.expect_value(t, c.client_bytes, CONVERSATION_BYTES_MAX)
	testing.expect_value(t, c.left_out, 8 + 40 * 60_000 - CONVERSATION_BYTES_MAX)
	for r in rows do packet_layers_free(&r.layers)
}

// ── Files ──

@(private = "file")
file_of :: proc(rows: []^Packet_Row, is_ng: bool) -> [dynamic]u8 {
	w: Packet_Writer
	defer packet_writer_free(&w)
	b := make([dynamic]u8, context.temp_allocator)
	packet_writer_begin(&w, is_ng, rows[0].link, &b)
	for r in rows do packet_writer_add(&w, r, &b)
	return b
}

@(test)
a_recording_comes_back_from_its_file_as_it_was :: proc(t: ^testing.T) {
	for is_ng in ([]bool{false, true}) {
		a, b := test_row(test_web()), test_row(test_web(7))
		defer { packet_layers_free(&a.layers); packet_layers_free(&b.layers) }
		a.at, b.at, b.size = 1_767_000_000.125, 1_767_000_001.5, 9_000
		if is_ng do a.network, b.network = "en0", "Wi-Fi" // the other kind has no room for it
		bytes := file_of({a, b, a}, is_ng)
		f, problem := packet_file_parse(bytes[:])
		defer packet_file_free(&f)
		testing.expect_value(t, problem, "")
		testing.expect(t, len(f.packets) == 3 && f.skipped == 0 && f.first == a.at)
		for want, i in ([]^Packet_Row{a, b, a}) {
			got := f.packets[i]
			testing.expect(t, got.link == LINK_ETHERNET && got.size == want.size && got.network == want.network && slice.equal(got.bytes, want.bytes))
			testing.expectf(t, abs(got.at - want.at) < 0.001, "%v", got.at)
		}
		// Only the last ones, and how many came before.
		last, _ := packet_file_parse(bytes[:], 1)
		defer packet_file_free(&last)
		testing.expect(t, len(last.packets) == 1 && last.skipped == 2 && last.first == a.at)
		few, _ := packet_file_parse(bytes[:], bytes_max = len(a.bytes) + len(b.bytes))
		defer packet_file_free(&few)
		testing.expect(t, len(few.packets) == 2 && few.skipped == 1)
		// A file that was cut off has everything before the cut.
		cut, _ := packet_file_parse(bytes[:len(bytes) - 5])
		defer packet_file_free(&cut)
		testing.expect_value(t, len(cut.packets), 2)
	}
}

@(test)
files_of_other_programs_are_read_too :: proc(t: ^testing.T) {
	// The big end first, and billionths of a second.
	big := []u8{0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 1, 0, 0, 0, 5, 0x1d, 0xcd, 0x65, 0, 0, 0, 0, 2, 0, 0, 0, 9, 7, 8}
	f, problem := packet_file_parse(big)
	defer packet_file_free(&f)
	testing.expect(t, problem == "" && len(f.packets) == 1 && f.packets[0].at == 5.5 && f.packets[0].size == 9 && f.packets[0].link == 1)

	ng := make([dynamic]u8, context.temp_allocator)
	append(&ng, 0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 28, 0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 28)
	append(&ng, 0, 0, 0, 1, 0, 0, 0, 40, 0, 101, 0, 0, 0, 0, 0xff, 0xff, 0, 2, 0, 4, 't', 'u', 'n', '0', 0, 9, 0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 40)
	append(&ng, 0, 0, 0, 99, 0, 0, 0, 16, 1, 2, 3, 4, 0, 0, 0, 16) // something unknown
	append(&ng, 0, 0, 0, 6, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0xdc, 0, 0, 0, 1, 0, 0, 0, 77, 0x45, 0, 0, 0, 0, 0, 0, 36)
	g, wrong := packet_file_parse(ng[:])
	defer packet_file_free(&g)
	testing.expect_value(t, wrong, "")
	testing.expect_value(t, len(g.packets), 1)
	if len(g.packets) == 1 do testing.expect(t, g.packets[0].at == 1.5 && g.packets[0].network == "tun0" && g.packets[0].link == 101 && g.packets[0].size == 77 && len(g.packets[0].bytes) == 1)

	for c in ([]struct { bytes: []u8, problem: string }{{nil, PACKET_FILE_CUT}, {{1, 2}, PACKET_FILE_CUT}, {big[:20], PACKET_FILE_CUT}, {transmute([]u8)string("%PDF-1.7 and so on"), PACKET_FILE_OTHER}}) {
		_, problem = packet_file_parse(c.bytes)
		testing.expect_value(t, problem, c.problem)
	}
}

@(test)
packets_of_different_networks_need_the_newer_kind_of_file :: proc(t: ^testing.T) {
	a := test_row(test_web())
	b := test_row(test_web()[14:], LINK_RAW_BSD)
	defer { packet_layers_free(&a.layers); packet_layers_free(&b.layers) }
	w: Packet_Writer
	bytes := make([dynamic]u8, context.temp_allocator)
	packet_writer_begin(&w, false, a.link, &bytes)
	testing.expect_value(t, packet_writer_add(&w, b, &bytes), PACKET_FILE_MIXED)
	f, _ := packet_file_parse(file_of({a, b}, true)[:])
	defer packet_file_free(&f)
	testing.expect(t, len(f.packets) == 2 && f.packets[1].link == LINK_RAW)
}

// ── Noise ──

@(test)
no_packet_can_do_harm :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 11)
	radio := test_radio(2437, -42, RADIO_CHECKSUM_AT_END)
	append(&radio, ..test_beacon())
	cooked := make([dynamic]u8, context.temp_allocator)
	append(&cooked, 0, 4, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0, 8, 0)
	append(&cooked, ..test_web()[14:])
	loop := make([dynamic]u8, context.temp_allocator)
	append(&loop, 2, 0, 0, 0)
	append(&loop, ..test_web()[14:])
	good := [][]u8{test_web(3), test_pktap(test_web()), radio[:], cooked[:], loop[:], test_web()[14:], test_udp({10, 0, 0, 1}, {1, 1, 1, 1}, 5_000, 443, {0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0, 0, 5, 0, 0, 0, 0, 1})}
	links := []i32{LINK_ETHERNET, LINK_PKTAP, LINK_RADIOTAP, LINK_COOKED, LINK_NULL, LINK_RAW, LINK_ETHERNET, LINK_COOKED2, LINK_LOOP, 999}
	kept := make([][]u8, len(good))
	for g, i in good do kept[i] = slice.clone(g)
	defer { for k in kept do delete(k); delete(kept) }
	filters: [4]Packet_Filter
	for text, i in ([]string{"tcp.port == 443 and not dns", "ip.addr == 10.0.0.1 or tls or wlan.ssid contains t", "frame.len > 90 && http", "curl"}) do filters[i], _ = packet_filter_compile(text)
	defer for &f in filters do packet_filter_free(&f)

	for round in 0 ..< NOISE_ROUNDS {
		i := round % len(kept)
		b := damaged(kept[i])
		rows := make([dynamic]^Packet_Row, context.temp_allocator)
		append(&rows, test_row(b, rand.float64() < 0.8 ? links[i] : links[rand.int_max(len(links))]))
		append(&rows, test_row(kept[i], links[i], 2))
		row := rows[0]
		for s in packet_sections(&row.layers, &row.packet) do if s.has_bytes {
			testing.expect(t, s.at.from >= 0 && s.at.from <= s.at.to && int(s.at.to) <= len(b))
			ascii_text(part_bytes(b, s.at))
		}
		words_packet(&row.layers, b)
		for line in 0 ..< hex_row_count(b) do hex_row(b, line)
		for &f in filters do packet_filter_matches(&f, row)
		conversation_free(conversation_make(row, rows[:]))
		for r in rows do packet_layers_free(&r.layers)
		free_all(context.temp_allocator)
	}
}

@(test)
no_file_and_no_question_can_do_harm :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 12)
	a, b := test_row(test_web()), test_row(test_pktap(test_web()), LINK_PKTAP)
	b.network = "en0"
	files := [2][]u8{slice.clone(file_of({a, a, a}, false)[:]), slice.clone(file_of({a, b, a}, true)[:])}
	defer for f in files do delete(f)
	words := []string{"(", ")", "!", "&&", "||", "==", "!=", ">=", "<", "contains", "tcp", "tcp.port", "ip.addr", "443", "\"", "'", "and", "not", "or", "=", "é", "\xff", "dns.qry.name", "0x10", "matches"}
	kept := Packet_Row{packet = {bytes = slice.clone(a.bytes), link = LINK_ETHERNET}}
	kept.layers = packet_take_apart(kept.bytes, LINK_ETHERNET)
	defer { packet_layers_free(&kept.layers); delete(kept.bytes) }
	packet_layers_free(&a.layers)
	packet_layers_free(&b.layers)
	for round in 0 ..< NOISE_ROUNDS {
		f, _ := packet_file_parse(damaged(files[round % 2]), rand.float64() < 0.5 ? 2 : max(int))
		packet_file_free(&f)
		text := strings.builder_make(context.temp_allocator)
		for _ in 0 ..< rand.int_max(12) {
			strings.write_string(&text, rand.choice(words))
			if rand.float64() < 0.8 do strings.write_byte(&text, ' ')
		}
		q, problem := packet_filter_compile(strings.to_string(text))
		testing.expect(t, problem == "" || q.kind == .Everything)
		packet_filter_matches(&q, &kept)
		packet_filter_free(&q)
		free_all(context.temp_allocator)
	}
}
