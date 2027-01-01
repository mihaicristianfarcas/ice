package ice

import "core:encoding/endian"
import "core:fmt"
import "core:strings"

// Takes one packet apart, from what the network card saw to what the program said. It only notes where things are: texts are
// made from the bytes when somebody looks. Every length is checked, and each step reads further in than the one before.

// A part of a packet's bytes.
Packet_Part :: struct { from, to: i32 }

part_size :: proc(s: Packet_Part) -> int { return int(max(0, s.to - s.from)) }

// Never more than there is, whatever it says.
part_bytes :: proc(bytes: []u8, s: Packet_Part) -> []u8 {
	from := clamp(int(s.from), 0, len(bytes))
	return bytes[from:clamp(int(s.to), from, len(bytes))]
}

Mac :: [6]u8

Packet_Direction :: enum u8 { Unknown, In, Out }

// What macOS writes in front of a packet: whose it is.
Pktap_Layer :: struct {
	at:                        Packet_Part,
	inner:                     i32, // the link type of what follows
	network, program, helper:  Packet_Part, // texts. `helper` is on whose behalf, when that is another program
	pid, helper_pid:           i32,
	direction:                 Packet_Direction,
}
Loopback_Layer :: struct { at: Packet_Part, family: u32 }
// What Linux writes instead of an Ethernet header when it listens everywhere.
Cooked_Layer :: struct { at: Packet_Part, kind, hardware, type: u16, address: Mac, address_size: u8 }

Radio_Field :: enum u8 { Clock, Flags, Rate, Channel, Signal, Noise, Antenna }
Radio_Layer :: struct {
	at:                       Packet_Part,
	clock:                    u64,
	frequency, channel_flags: u16,
	flags, rate, antenna:     u8,
	signal, noise:            i8,
	has:                      bit_set[Radio_Field; u8],
}
RADIO_CHECKSUM_AT_END :: 0x10
RADIO_PADDED :: 0x20
RADIO_DAMAGED :: 0x40

Ethernet_Layer :: struct { at: Packet_Part, to, from: Mac, type, vlan: u16, has_vlan: bool }
Llc_Layer :: struct { at: Packet_Part, type: u16 }

Ipv4_Layer :: struct {
	at:                                Packet_Part,
	from, to:                          Address,
	total, id, fragment, checksum:     u16,
	service, flags, ttl, protocol:     u8,
	is_right:                          bool, // its checksum
}
IPV6_EXTENSIONS_MAX :: 8 // that are named. All of them are passed over
Ipv6_Layer :: struct {
	at:                             Packet_Part,
	from, to:                       Address,
	flow:                           u32,
	size:                           u16,
	class, next, hops, protocol:    u8,
	extensions:                     [IPV6_EXTENSIONS_MAX]u8,
	extension_count:                u8,
}
Arp_Layer :: struct { at: Packet_Part, operation: u16, sender, target: Mac, sender_ip, target_ip: Address }
Other_Network :: struct { at: Packet_Part, type: u16 }
Packet_Network :: union { Ipv4_Layer, Ipv6_Layer, Arp_Layer, Other_Network }

TCP_FIN :: 0x01
TCP_SYN :: 0x02
TCP_RST :: 0x04
TCP_PSH :: 0x08
TCP_ACK :: 0x10

Tcp_Layer :: struct { at: Packet_Part, sequence, acknowledged: u32, from_port, to_port, flags, window, checksum, urgent: u16 }
Udp_Layer :: struct { at: Packet_Part, from_port, to_port, size, checksum: u16 }
Icmp_Layer :: struct { at: Packet_Part, checksum: u16, kind, code: u8, is_v6: bool }
Fragment :: struct { at: Packet_Part } // a later part of a packet that was cut up
Other_Transport :: struct { at: Packet_Part, protocol: u8 }
Packet_Transport :: union { Tcp_Layer, Udp_Layer, Icmp_Layer, Fragment, Other_Transport }

Quic_Kind :: enum u8 { Initial, Early, Handshake, Retry, Versions, Protected }
Quic_Layer :: struct { kind: Quic_Kind, version: u32, to_id, from_id: Packet_Part }

Packet_Note :: enum u8 {
	None, Unknown_Link, Cut_Pktap, Bad_Pktap, Cut_Loopback, Unknown_Family, Unknown_Ip, Bad_Radio, Damaged, Cut_Wifi, Encrypted,
	Cut_Ethernet, Cut_Vlan, Cut_Cooked,
}

Packet_Layers :: struct {
	pktap:       Maybe(Pktap_Layer),
	loopback:    Maybe(Loopback_Layer),
	cooked:      Maybe(Cooked_Layer),
	radio:       Maybe(Radio_Layer),
	wifi:        Maybe(Wifi_Layer),
	management:  Maybe(Wifi_Management),
	ethernet:    Maybe(Ethernet_Layer),
	llc:         Maybe(Llc_Layer),
	network:     Packet_Network,
	transport:   Packet_Transport,
	quic:        Maybe(Quic_Layer),
	lookup:      ^Name_Question, // these three are owned, see `packet_layers_free`
	hello:       ^Hello, // with an empty `version` when the rest of it is in a later packet
	web_line:    string,
	is_web:      bool,
	payload:     Packet_Part, // what is left when everything known is taken off
	note:        Packet_Note,
	note_number: i64,
}

packet_layers_free :: proc(l: ^Packet_Layers) {
	if l.lookup != nil { wire_free(l.lookup); free(l.lookup) }
	if l.hello != nil { wire_free(l.hello); free(l.hello) }
	delete(l.web_line)
	l^ = {}
}

packet_is_damaged :: proc(l: ^Packet_Layers) -> bool {
	r, ok := l.radio.?
	return ok && r.flags & RADIO_DAMAGED != 0
}

// Both ends of a TCP or UDP packet.
Packet_Ends :: struct { from, to: Address, from_port, to_port: u16, transport: Transport }

packet_ends :: proc(l: ^Packet_Layers) -> (e: Packet_Ends, ok: bool) {
	#partial switch n in l.network {
	case Ipv4_Layer: e.from, e.to = n.from, n.to
	case Ipv6_Layer: e.from, e.to = n.from, n.to
	case: return
	}
	#partial switch t in l.transport {
	case Tcp_Layer: e.transport, e.from_port, e.to_port = .TCP, t.from_port, t.to_port
	case Udp_Layer: e.transport, e.from_port, e.to_port = .UDP, t.from_port, t.to_port
	case: return
	}
	return e, true
}

packet_ends_turned :: proc(e: Packet_Ends) -> Packet_Ends { return {e.to, e.from, e.to_port, e.from_port, e.transport} }

@(private = "file")
be16 :: proc(b: []u8, at: int) -> u16 { return endian.unchecked_get_u16be(b[at:]) }
@(private = "file")
be32 :: proc(b: []u8, at: int) -> u32 { return endian.unchecked_get_u32be(b[at:]) }
@(private = "file")
le32 :: proc(b: []u8, at: int) -> u32 { return endian.unchecked_get_u32le(b[at:]) }
@(private = "file")
mac_at :: proc(b: []u8, at: int) -> (m: Mac) { copy(m[:], b[at:at + 6]); return }
@(private = "file")
part :: proc(from, to: int) -> Packet_Part { return {i32(from), i32(max(from, to))} }

// `looks_inside`: also at what the programs said, not only at who talks with whom. The caller lets go of it with
// `packet_layers_free`.
packet_take_apart :: proc(bytes: []u8, link: i32, looks_inside := true) -> (l: Packet_Layers) {
	b := bytes[:min(len(bytes), int(max(i32)))]
	l.payload = part(len(b), len(b))
	take_link(&l, b, link, 0, len(b))
	if looks_inside do take_words(&l, b)
	return
}

@(private = "file")
take_link :: proc(l: ^Packet_Layers, b: []u8, link: i32, start, end: int) {
	switch link {
	case LINK_RADIOTAP: take_radio(l, b, start, end)
	case LINK_ETHERNET: take_ethernet(l, b, start, end)
	case LINK_NULL, LINK_LOOP: take_loopback(l, b, link, start, end)
	case LINK_RAW, LINK_RAW_BSD, LINK_RAW_OPENBSD:
		if start >= end do return
		switch version := b[start] >> 4; version {
		case 4: take_ipv4(l, b, start, end)
		case 6: take_ipv6(l, b, start, end)
		case: l.note, l.note_number = .Unknown_Ip, i64(version)
		}
	case LINK_COOKED, LINK_COOKED2: take_cooked(l, b, link, start, end)
	case LINK_PKTAP, LINK_PKTAP_FILE: take_pktap(l, b, start, end)
	case: l.note, l.note_number = .Unknown_Link, i64(link)
	}
}

PKTAP_SMALLEST :: 108

@(private = "file")
take_pktap :: proc(l: ^Packet_Layers, b: []u8, start, end: int) {
	if start + PKTAP_SMALLEST > end { l.note = .Cut_Pktap; return }
	size := int(le32(b, start))
	if size < PKTAP_SMALLEST || start + size > end { l.note, l.note_number = .Bad_Pktap, i64(size); return }
	text :: proc(b: []u8, from, most: int) -> Packet_Part {
		to := from
		for to < from + most && b[to] != 0 do to += 1
		return part(from, to)
	}
	flags := le32(b, start + 36)
	p := Pktap_Layer{
		at = part(start, start + size), inner = i32(le32(b, start + 8)),
		network = text(b, start + 12, 24), program = text(b, start + 56, 20), helper = text(b, start + 88, 20),
		pid = i32(le32(b, start + 52)), helper_pid = i32(le32(b, start + 84)),
		direction = flags & 1 != 0 ? .In : flags & 2 != 0 ? .Out : .Unknown,
	}
	l.pktap = p
	if le32(b, start + 4) != 1 do return // not a packet
	// The kernel can leave room before the packet and behind it.
	before, behind := int(i32(le32(b, start + 44))), int(i32(le32(b, start + 48)))
	from := min(end, start + size + max(0, before))
	if p.inner != LINK_PKTAP && p.inner != LINK_PKTAP_FILE do take_link(l, b, p.inner, from, max(from, end - max(0, behind)))
}

@(private = "file")
take_loopback :: proc(l: ^Packet_Layers, b: []u8, link: i32, start, end: int) {
	if start + 4 > end { l.note = .Cut_Loopback; return }
	family := link == LINK_LOOP ? be32(b, start) : le32(b, start)
	// Written by the computer that listened, and that one may have started with the other end.
	if family > 0xffff do family = be32(b, start)
	l.loopback = Loopback_Layer{part(start, start + 4), family}
	l.payload = part(start + 4, end)
	switch family {
	case 2: take_ipv4(l, b, start + 4, end)
	case 10, 23, 24, 28, 30: take_ipv6(l, b, start + 4, end) // Linux, Windows, and three kinds of BSD
	case: l.note, l.note_number = .Unknown_Family, i64(family)
	}
}

@(private = "file")
take_cooked :: proc(l: ^Packet_Layers, b: []u8, link: i32, start, end: int) {
	size := link == LINK_COOKED ? 16 : 20
	if start + size > end { l.note = .Cut_Cooked; return }
	c := Cooked_Layer{at = part(start, start + size)}
	if link == LINK_COOKED {
		c.kind, c.hardware, c.type = be16(b, start), be16(b, start + 2), be16(b, start + 14)
		c.address_size, c.address = u8(min(8, be16(b, start + 4))), mac_at(b, start + 6)
	} else {
		c.type, c.hardware, c.kind = be16(b, start), be16(b, start + 8), u16(b[start + 10])
		c.address_size, c.address = min(8, b[start + 11]), mac_at(b, start + 12)
	}
	l.cooked = c
	take_type(l, b, c.type, start + size, end)
}

@(private = "file")
take_radio :: proc(l: ^Packet_Layers, b: []u8, start, end: int) {
	r, ok := radio_parse(b, start, end)
	if !ok { l.note = .Bad_Radio; return }
	l.radio = r
	from, to := int(r.at.to), end
	if r.flags & RADIO_CHECKSUM_AT_END != 0 && to >= from + 4 do to -= 4
	if r.flags & RADIO_DAMAGED != 0 do l.note = .Damaged
	w, is_wifi := wifi_parse(b, from, to)
	if !is_wifi { l.note = .Cut_Wifi; return }
	l.wifi = w
	head := part_size(w.at)
	if r.flags & RADIO_PADDED != 0 do head = (head + 3) / 4 * 4
	from = min(to, from + head)
	l.payload = part(from, to)
	switch {
	case w.type == .Management:
		if m, has := wifi_management_parse(b, w.subtype, from, to); has do l.management = m
	case w.type == .Data && w.flags & WIFI_PROTECTED != 0:
		if l.note == .None do l.note = .Encrypted
	case w.type == .Data && w.subtype & 4 == 0:
		if from + 8 > to || b[from] != 0xaa || b[from + 1] != 0xaa || b[from + 2] != 3 do return
		llc := Llc_Layer{part(from, from + 8), be16(b, from + 6)}
		l.llc = llc
		take_type(l, b, llc.type, from + 8, to)
	}
}

@(private = "file")
take_ethernet :: proc(l: ^Packet_Layers, b: []u8, start, end: int) {
	if start + 14 > end { l.note = .Cut_Ethernet; return }
	e := Ethernet_Layer{to = mac_at(b, start), from = mac_at(b, start + 6), type = be16(b, start + 12)}
	next := start + 14
	// A network can put its own number before the type.
	if e.type == 0x8100 {
		if start + 18 > end { l.note = .Cut_Vlan; return }
		e.vlan, e.has_vlan, e.type = be16(b, start + 14) & 0xfff, true, be16(b, start + 16)
		next = start + 18
	}
	e.at = part(start, next)
	l.ethernet = e
	take_type(l, b, e.type, next, end)
}

@(private = "file")
take_type :: proc(l: ^Packet_Layers, b: []u8, type: u16, start, end: int) {
	l.payload = part(start, end)
	switch type {
	case 0x0800: take_ipv4(l, b, start, end)
	case 0x86dd: take_ipv6(l, b, start, end)
	case 0x0806:
		// Only between Ethernet and IPv4 addresses, which is the only one there is.
		if start + 28 > end || be32(b, start) != 0x0001_0800 || b[start + 4] != 6 || b[start + 5] != 4 {
			l.network = Other_Network{part(start, end), type}
			return
		}
		ip :: proc(b: []u8, at: int) -> Address { return address_v4(b[at], b[at + 1], b[at + 2], b[at + 3]) }
		l.network = Arp_Layer{part(start, start + 28), be16(b, start + 6), mac_at(b, start + 8), mac_at(b, start + 18), ip(b, start + 14), ip(b, start + 24)}
		l.payload = part(end, end)
	case: l.network = Other_Network{part(start, end), type}
	}
}

// As every internet header has it (RFC 1071). 0 when it was already in there, and is right.
internet_checksum :: proc(b: []u8) -> u16 {
	sum: u32
	for i := 0; i < len(b); i += 2 do sum += u32(b[i]) << 8 | (i + 1 < len(b) ? u32(b[i + 1]) : 0)
	for sum > 0xffff do sum = sum & 0xffff + sum >> 16
	return ~u16(sum)
}

@(private = "file")
take_ipv4 :: proc(l: ^Packet_Layers, b: []u8, start, end: int) {
	if start >= end do return
	head := int(b[start] & 15) * 4
	if b[start] >> 4 != 4 || head < 20 || start + head > end do return
	pieces := be16(b, start + 6)
	h := Ipv4_Layer{
		at = part(start, start + head), service = b[start + 1], total = be16(b, start + 2), id = be16(b, start + 4),
		flags = u8(pieces >> 13), fragment = pieces & 0x1fff, ttl = b[start + 8], protocol = b[start + 9], checksum = be16(b, start + 10),
		is_right = internet_checksum(b[start:start + head]) == 0,
		from = address_v4(b[start + 12], b[start + 13], b[start + 14], b[start + 15]),
		to = address_v4(b[start + 16], b[start + 17], b[start + 18], b[start + 19]),
	}
	l.network = h
	stop := int(h.total) >= head ? min(start + int(h.total), end) : end
	l.payload = part(start + head, stop)
	// Only the first part of a packet that was cut up has the ports.
	if h.fragment != 0 do l.transport = Fragment{l.payload}
	else do take_transport(l, b, h.protocol, false, start + head, stop)
}

@(private = "file")
take_ipv6 :: proc(l: ^Packet_Layers, b: []u8, start, end: int) {
	if start + 40 > end || b[start] >> 4 != 6 do return
	first := be32(b, start)
	from, to: [16]u8
	copy(from[:], b[start + 8:start + 24])
	copy(to[:], b[start + 24:start + 40])
	h := Ipv6_Layer{class = u8(first >> 20), flow = first & 0xf_ffff, size = be16(b, start + 4), next = b[start + 6], hops = b[start + 7], from = address_v6(from), to = address_v6(to)}
	stop := h.size == 0 ? end : min(start + 40 + int(h.size), end)
	h.protocol = h.next
	at := start + 40
	is_later := false
	extensions: for at + 8 <= stop {
		size: int
		switch h.protocol {
		case 0, 43, 60: size = (int(b[at + 1]) + 1) * 8
		case 44:
			size = 8
			if be16(b, at + 2) >> 3 != 0 do is_later = true
		case 51: size = (int(b[at + 1]) + 2) * 4
		case: break extensions
		}
		if at + size > stop do break
		if h.extension_count < IPV6_EXTENSIONS_MAX {
			h.extensions[h.extension_count] = h.protocol
			h.extension_count += 1
		}
		h.protocol = b[at]
		at += size
		if is_later do break // what follows is the middle of something
	}
	h.at = part(start, at)
	l.network = h
	l.payload = part(at, stop)
	if is_later do l.transport = Fragment{l.payload}
	else do take_transport(l, b, h.protocol, true, at, stop)
}

@(private = "file")
take_transport :: proc(l: ^Packet_Layers, b: []u8, protocol: u8, is_v6: bool, start, end: int) {
	switch protocol {
	case 6:
		if start + 20 > end do return
		head := int(b[start + 12] >> 4) * 4
		if head < 20 || start + head > end do return
		l.transport = Tcp_Layer{
			at = part(start, start + head), from_port = be16(b, start), to_port = be16(b, start + 2),
			sequence = be32(b, start + 4), acknowledged = be32(b, start + 8), flags = be16(b, start + 12) & 0x1ff,
			window = be16(b, start + 14), checksum = be16(b, start + 16), urgent = be16(b, start + 18),
		}
		l.payload = part(start + head, end)
	case 17:
		if start + 8 > end do return
		u := Udp_Layer{part(start, start + 8), be16(b, start), be16(b, start + 2), be16(b, start + 4), be16(b, start + 6)}
		l.transport = u
		l.payload = part(start + 8, u.size >= 8 ? min(start + int(u.size), end) : end)
	case 1, 58:
		if start + 4 > end do return
		l.transport = Icmp_Layer{part(start, start + 4), be16(b, start + 2), b[start], b[start + 1], is_v6}
		l.payload = part(start + 4, end)
	case: l.transport = Other_Transport{part(start, end), protocol}
	}
}

// ── What was said ──

@(private = "file")
HTTP2_BEGINNING :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

@(private = "file")
take_words :: proc(l: ^Packet_Layers, b: []u8) {
	said := part_bytes(b, l.payload)
	if len(said) == 0 do return
	#partial switch t in l.transport {
	case Tcp_Layer:
		if host, is_greeting := parse_greeting(said); is_greeting {
			hello, _ := tls_hello_parse(said)
			// Long ones go on in the next packet. The name is often in this one.
			if hello == nil do hello = new_clone(Hello{name = strings.clone(host)})
			l.hello = hello
		} else if strings.has_prefix(string(said), HTTP2_BEGINNING) {
			l.is_web, l.web_line = true, http2_line(said)
		} else if starts_like_http(string(said)) || t.from_port == 80 || t.to_port == 80 {
			l.is_web, l.web_line = true, first_line(said)
		} else if t.from_port == 53 || t.to_port == 53 {
			l.lookup = dns_parse(said, true)
		}
	case Udp_Layer:
		switch {
		case t.from_port == 53 || t.to_port == 53 || t.from_port == 5353 || t.to_port == 5353: l.lookup = dns_parse(said)
		case t.from_port == 443 || t.to_port == 443:
			q, ok := quic_head(b, l.payload)
			if !ok do return
			l.quic = q
			if q.kind != .Initial do return
			reader: Quic_Reader
			l.hello, _ = quic_reader_feed(&reader, said)
			quic_reader_free(&reader)
		}
	}
}

@(private = "file")
starts_like_http :: proc(s: string) -> bool {
	for begins in ([?]string{"GET ", "POST ", "PUT ", "PATCH ", "HEAD ", "DELETE ", "OPTIONS ", "CONNECT ", "TRACE ", "HTTP/"}) do if strings.has_prefix(s, begins) do return true
	return false
}

WEB_LINE_MAX :: 240

// Up to the end of the line. What isn't a letter becomes a dot.
@(private = "file")
first_line :: proc(b: []u8) -> string {
	line: [WEB_LINE_MAX]u8
	n := 0
	for c in b {
		if c == '\n' || n == len(line) do break
		if c == '\r' do continue
		line[n] = c >= 0x20 && c < 0x7f || c == '\t' ? c : '.'
		n += 1
	}
	return strings.clone(string(line[:n]))
}

// The first request on an HTTP/2 connection, or what comes first instead.
@(private = "file")
http2_line :: proc(b: []u8) -> string {
	r := traffic_reader_make("", false)
	exchanges: [dynamic]Exchange
	defer {
		for &e in exchanges do wire_free(&e)
		delete(exchanges)
		traffic_reader_free(r)
	}
	traffic_reader_feed(r, b, true, 0, &exchanges)
	if len(exchanges) == 0 do traffic_reader_finish(r, 0, &exchanges)
	if len(exchanges) > 0 {
		e := exchanges[0]
		kind := "HTTP/2"
		for h in e.request_headers do if strings.equal_fold(h.name, "content-type") && strings.contains(h.value, "application/grpc") do kind = "HTTP/2 gRPC"
		return fmt.aprintf("%s %s %s", kind, visible(e.method, 20), visible(e.path, WEB_LINE_MAX))
	}
	FRAMES := [?]string{"DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION"}
	if at := len(HTTP2_BEGINNING) + 3; len(b) >= at + 6 && int(b[at]) < len(FRAMES) do return fmt.aprintf("HTTP/2 Preface + %s", FRAMES[b[at]])
	return strings.clone("HTTP/2 Connection Preface")
}

@(private = "file")
quic_head :: proc(b: []u8, at: Packet_Part) -> (q: Quic_Layer, ok: bool) {
	start, end := int(at.from), int(at.to)
	if start >= end || b[start] & 0x40 == 0 do return
	if b[start] & 0x80 == 0 {
		q.kind = .Protected
		q.to_id = part(start + 1, min(start + 9, end)) // nobody but the two ends knows how long it is
		return q, true
	}
	if start + 7 > end do return
	q.version = be32(b, start + 1)
	to := start + 6 + int(b[start + 5])
	if to >= end do return
	from := to + 1 + int(b[to])
	if from > end do return
	q.to_id, q.from_id = part(start + 6, to), part(to + 1, from)
	KINDS := [4]Quic_Kind{.Initial, .Early, .Handshake, .Retry}
	number := b[start] >> 4 & 3
	// The second version counts them from another place, so that nobody on the way relies on them.
	if q.version == QUIC_V2 do number = (number + 3) & 3
	q.kind = q.version == 0 ? .Versions : KINDS[number]
	return q, true
}

