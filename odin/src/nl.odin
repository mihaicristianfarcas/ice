package ice

import "core:encoding/endian"

// How Linux and its programs talk about packets and connections: netlink messages with attributes, of which some hold others.
// Reading and writing them needs nothing of Linux, so it is here, where every system's tests can feed it noise. Numbers are
// in the computer's own order in the frame, and in the network's in nearly everything netfilter says.

NL_DONE :: 3
NL_ERROR :: 2
NL_REQUEST :: 0x1
NL_ACK :: 0x4
NL_DUMP :: 0x300

NF_CONNTRACK :: 1 // the parts of netfilter
NF_QUEUE :: 3
NF_LOG :: 4
NF_TABLES :: 10

Nl_Message :: struct { kind, flags: u16, sequence: u32, body: []u8 }

nl_next :: proc(rest: ^[]u8) -> (m: Nl_Message, ok: bool) {
	b := rest^
	if len(b) < 16 do return
	length := int(endian.unchecked_get_u32le(b))
	if length < 16 || length > len(b) do return
	m = {endian.unchecked_get_u16le(b[4:]), endian.unchecked_get_u16le(b[6:]), endian.unchecked_get_u32le(b[8:]), b[16:length]}
	rest^ = b[min(len(b), (length + 3) & ~int(3)):]
	return m, true
}

Nl_Attribute :: struct { kind: u16, value: []u8 }

nl_attribute :: proc(rest: ^[]u8) -> (a: Nl_Attribute, ok: bool) {
	b := rest^
	if len(b) < 4 do return
	length := int(endian.unchecked_get_u16le(b))
	if length < 4 || length > len(b) do return
	a = {endian.unchecked_get_u16le(b[2:]) & 0x3fff, b[4:length]} // the two bits on top say how it is written
	rest^ = b[min(len(b), (length + 3) & ~int(3)):]
	return a, true
}

@(private = "file")
be :: proc(value: []u8) -> (n: u64) {
	for b in value[:min(len(value), 8)] do n = n << 8 | u64(b)
	return
}

// ── Writing ──

nl_begin :: proc(to: ^[dynamic]u8, kind, flags: u16, sequence: u32 = 0) -> (start: int) {
	start = len(to)
	head: [16]u8
	endian.unchecked_put_u16le(head[4:], kind)
	endian.unchecked_put_u16le(head[6:], flags)
	endian.unchecked_put_u32le(head[8:], sequence)
	append(to, ..head[:])
	return
}

nl_end :: proc(to: ^[dynamic]u8, start: int) { endian.unchecked_put_u32le(to[start:], u32(len(to) - start)) }

// To one of netfilter's parts. `resource` is the number of a queue or a group.
nl_begin_netfilter :: proc(to: ^[dynamic]u8, part, kind, flags: u16, family: u8 = 0, resource: u16 = 0, sequence: u32 = 0) -> int {
	start := nl_begin(to, part << 8 | kind, flags | NL_REQUEST, sequence)
	append(to, family, 0, u8(resource >> 8), u8(resource))
	return start
}

nl_put :: proc(to: ^[dynamic]u8, kind: u16, value: []u8) {
	length := 4 + len(value)
	append(to, u8(length), u8(length >> 8), u8(kind), u8(kind >> 8))
	append(to, ..value)
	for len(to) % 4 != 0 do append(to, 0)
}

nl_put_u32 :: proc(to: ^[dynamic]u8, kind: u16, value: u32) { nl_put(to, kind, {u8(value >> 24), u8(value >> 16), u8(value >> 8), u8(value)}) }
nl_put_u16 :: proc(to: ^[dynamic]u8, kind: u16, value: u16) { nl_put(to, kind, {u8(value >> 8), u8(value)}) }

nl_begin_nest :: proc(to: ^[dynamic]u8, kind: u16) -> (start: int) {
	start = len(to)
	nl_put(to, kind | 0x8000, nil)
	return
}

nl_end_nest :: proc(to: ^[dynamic]u8, start: int) { endian.unchecked_put_u16le(to[start:], u16(len(to) - start)) }

// ── A packet that netfilter shows ──

Shown_Packet :: struct {
	id:           u32, // for the verdict, only from the queue
	hook:         u8,
	device:       u32, // the interface it leaves through or came from
	mark:         u32, // of its connection
	user:         u32,
	has_user:     bool,
	bytes:        []u8, // from the IP header on
}

HOOK_OUT :: 3

// `body` begins with netfilter's four bytes.
queue_packet_parse :: proc(body: []u8) -> (p: Shown_Packet, ok: bool) {
	if len(body) < 4 do return
	rest := body[4:]
	for a in nl_attribute(&rest) do switch a.kind {
	case 1: if len(a.value) >= 7 do p.id, p.hook, ok = u32(be(a.value[:4])), a.value[6], true
	case 5, 6: if n := u32(be(a.value)); n != 0 do p.device = n
	case 10: p.bytes = a.value
	case 11: if t, is_track := track_parse_attributes(a.value); is_track do p.mark = t.mark
	case 16: p.user, p.has_user = u32(be(a.value)), true
	}
	return
}

log_packet_parse :: proc(body: []u8) -> (p: Shown_Packet, group: u16, ok: bool) {
	if len(body) < 4 do return
	group = u16(be(body[2:4]))
	rest := body[4:]
	for a in nl_attribute(&rest) do switch a.kind {
	case 1: if len(a.value) >= 3 do p.hook, ok = a.value[2], true
	case 4, 5: if n := u32(be(a.value)); n != 0 do p.device = n
	case 9: p.bytes = a.value
	case 11: p.user, p.has_user = u32(be(a.value)), true
	}
	return
}

// ── A connection as the kernel tracks it ──

Track :: struct {
	from, to:                 Address, // of whoever began it, before anything was redirected
	from_port, to_port:       u16,
	protocol:                 u8,
	mark:                     u32,
	out, inn:                 u64, // with headers
	out_packets, in_packets:  u64,
}

track_parse :: proc(body: []u8) -> (t: Track, ok: bool) {
	if len(body) < 4 do return
	return track_parse_attributes(body[4:])
}

@(private = "file")
track_parse_attributes :: proc(bytes: []u8) -> (t: Track, ok: bool) {
	rest := bytes
	for a in nl_attribute(&rest) do switch a.kind {
	case 1:
		inner := a.value
		for part in nl_attribute(&inner) {
			fields := part.value
			for f in nl_attribute(&fields) do switch part.kind << 8 | f.kind {
			case 0x101, 0x102:
				if len(f.value) != 4 do return
				where_to := f.kind == 1 ? &t.from : &t.to
				where_to^ = address_v4(f.value[0], f.value[1], f.value[2], f.value[3])
			case 0x103, 0x104:
				if len(f.value) != 16 do return
				whole: [16]u8
				copy(whole[:], f.value)
				where_to := f.kind == 3 ? &t.from : &t.to
				where_to^ = address_v6(whole)
			case 0x201: if len(f.value) >= 1 do t.protocol, ok = f.value[0], true
			case 0x202: t.from_port = u16(be(f.value))
			case 0x203: t.to_port = u16(be(f.value))
			}
		}
	case 8: t.mark = u32(be(a.value))
	case 9, 10:
		inner := a.value
		for f in nl_attribute(&inner) {
			is_out, n := a.kind == 9, be(f.value)
			switch f.kind {
			case 1: if is_out do t.out_packets = n; else do t.in_packets = n
			case 2: if is_out do t.out = n; else do t.inn = n
			}
		}
	}
	return
}

// Which connection a message is about.
track_put :: proc(to: ^[dynamic]u8, from, dest: Address, from_port, to_port: u16, protocol: u8) {
	put_address :: proc(to: ^[dynamic]u8, kind: u16, a: Address) {
		bytes := a.bytes
		nl_put(to, a.is_v6 ? kind + 2 : kind, bytes[:a.is_v6 ? 16 : 4])
	}
	tuple := nl_begin_nest(to, 1)
	ip := nl_begin_nest(to, 1)
	put_address(to, 1, from)
	put_address(to, 2, dest)
	nl_end_nest(to, ip)
	proto := nl_begin_nest(to, 2)
	nl_put(to, 1, {protocol})
	nl_put_u16(to, 2, from_port)
	nl_put_u16(to, 3, to_port)
	nl_end_nest(to, proto)
	nl_end_nest(to, tuple)
}

// ── A packet from its IP header on ──

// Only what the filter needs, on the way of a connection that waits. What a person wants to know about a packet is in the
// Packets page’s own reading of it.
Ip_Packet :: struct {
	from, to:           Address,
	from_port, to_port: u16,
	protocol:           u8, // 6 or 17
	is_syn, is_ack:     bool,
	sequence:           u32,
	body:               []u8,
}

IP_TCP :: 6
IP_UDP :: 17

// `ok` is false for a later piece of a packet that was cut up, and for everything that is neither TCP nor UDP.
ip_packet_parse :: proc(bytes: []u8) -> (p: Ip_Packet, ok: bool) {
	b := bytes
	if len(b) < 20 do return
	switch b[0] >> 4 {
	case 4:
		size, total := int(b[0] & 15) * 4, int(b[2]) << 8 | int(b[3])
		if size < 20 || len(b) < size || (int(b[6]) << 8 | int(b[7])) & 0x1fff != 0 do return
		p.protocol = b[9]
		p.from, p.to = address_v4(b[12], b[13], b[14], b[15]), address_v4(b[16], b[17], b[18], b[19])
		// 0 for one that the network card will cut into pieces.
		if total >= size && total < len(b) do b = b[:total]
		b = b[size:]
	case 6:
		if len(b) < 40 do return
		from, to: [16]u8
		copy(from[:], b[8:24])
		copy(to[:], b[24:40])
		p.from, p.to = address_v6(from), address_v6(to)
		next, total := b[6], 40 + (int(b[4]) << 8 | int(b[5]))
		if total > 40 && total < len(b) do b = b[:total]
		b = b[40:]
		for steps := 0; ; steps += 1 {
			switch next {
			case IP_TCP, IP_UDP:
				p.protocol = next
			case 0, 43, 60, 51: // options and other headers that say how long they are
				if len(b) < 8 || steps >= 8 do return
				size := next == 51 ? (int(b[1]) + 2) * 4 : (int(b[1]) + 1) * 8
				if len(b) < size do return
				next = b[0]
				b = b[size:]
				continue
			case 44:
				if len(b) < 8 || (int(b[2]) << 8 | int(b[3])) & 0xfff8 != 0 do return
				next = b[0]
				b = b[8:]
				continue
			case: return
			}
			break
		}
	case: return
	}
	switch p.protocol {
	case IP_TCP:
		if len(b) < 20 do return
		size := int(b[12] >> 4) * 4
		if size < 20 || size > len(b) do return
		p.sequence = u32(be(b[4:8]))
		p.is_syn, p.is_ack = b[13] & 2 != 0, b[13] & 16 != 0
		p.body = b[size:]
	case IP_UDP:
		if len(b) < 8 do return
		p.body = b[8:]
	case: return
	}
	p.from_port, p.to_port = u16(be(b[:2])), u16(be(b[2:4]))
	return p, true
}
