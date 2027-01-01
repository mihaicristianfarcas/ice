package ice

import "core:encoding/endian"
import "core:strconv"
import "core:strings"

// Everything that reads bytes from somewhere else. All of these check every length, always move forward, and are the same
// on every system, so that the tests can feed them noise.

// What the system said about one connection in one look.
Seen :: struct {
	local, remote:           Address,
	out, inn:                u64, // since it began
	inode:                   u64, // Linux names the socket, not the program
	pid:                     i32, // 0 when the system didn't say
	uid:                     u32,
	local_port, remote_port: u16,
	transport:               Transport,
	is_counted:              bool, // `out` and `inn` mean something
}

Port :: struct { number: u16, transport: Transport }

Look :: struct {
	seen:      [dynamic]Seen,
	listening: map[Port]bool, // what arrives at one of these was started by the other side
}

look_clear :: proc(l: ^Look) { clear(&l.seen); clear(&l.listening) }
look_free :: proc(l: ^Look) { delete(l.seen); delete(l.listening) }

LOOK_MAX :: 20_000

look_add :: proc(l: ^Look, s: Seen) { if len(l.seen) < LOOK_MAX do append(&l.seen, s) }

// ── nettop ──

// Rows of `nettop -L 1 -n -x -J bytes_in,bytes_out`: a program, then its connections.
//   Safari.512,8123,512,
//   tcp4 192.168.1.4:64534<->203.0.113.10:443,8123,512,
parse_nettop :: proc(text: string, look: ^Look) {
	rest := text
	pid: i32
	for line in strings.split_lines_iterator(&rest) {
		is_connection := strings.contains(line, "<->")
		// The two counts are the last ones. A program's name can hold commas.
		row := strings.trim_suffix(line, ",")
		at_out := strings.last_index_byte(row, ',')
		if at_out < 0 do continue
		out_text := row[at_out + 1:]
		row = row[:at_out]
		at_in := strings.last_index_byte(row, ',')
		if at_in < 0 do continue
		in_text := row[at_in + 1:]
		row = row[:at_in]
		if !is_connection {
			at := strings.last_index_byte(row, '.')
			n, ok := strconv.parse_int(row[at + 1:], 10)
			pid = ok && n > 0 && n <= int(max(i32)) ? i32(n) : 0
			continue
		}
		s := Seen{pid = pid, is_counted = true}
		switch {
		case strings.has_prefix(row, "tcp"): s.transport = .TCP
		case strings.has_prefix(row, "udp"): s.transport = .UDP
		case: continue
		}
		space, middle := strings.index_byte(row, ' '), strings.index(row, "<->")
		if space < 0 || space > middle do continue
		local, local_port, local_ok := parse_nettop_end(row[space + 1:middle])
		remote, remote_port, remote_ok := parse_nettop_end(row[middle + 3:])
		if local_port == 0 do continue
		if !remote_ok || remote_port == 0 {
			if s.transport == .TCP && len(look.listening) < LOOK_MAX do look.listening[{local_port, .TCP}] = true
			continue
		}
		if !local_ok do local = {is_v6 = remote.is_v6}
		s.local, s.remote, s.local_port, s.remote_port = local, remote, local_port, remote_port
		// An empty count means that nothing moved.
		s.inn, _ = strconv.parse_u64(in_text, 10)
		s.out, _ = strconv.parse_u64(out_text, 10)
		look_add(look, s)
	}
}

// "192.168.1.4:443", "2001:db8::1.443", "fe80::1%en0.443", "*:7000" and "*.7000". ok: there was an address.
@(private = "file")
parse_nettop_end :: proc(text: string) -> (a: Address, port: u16, ok: bool) {
	colon, dot := strings.last_index_byte(text, ':'), strings.last_index_byte(text, '.')
	is_v6 := strings.count(text, ":") > 1
	at := is_v6 || colon < 0 ? dot : colon
	if at < 0 do return
	n, is_number := strconv.parse_int(text[at + 1:], 10)
	if is_number && n > 0 && n < 65_536 do port = u16(n)
	host := text[:at]
	if zone := strings.index_byte(host, '%'); zone >= 0 do host = host[:zone]
	a, ok = address_parse(host)
	return
}

// ── Linux: what the kernel answers to sock_diag ──

DIAG_ROW :: 72 // an inet_diag_msg
TCP_LISTEN :: 10

// False when there is more to read.
parse_diag :: proc(bytes: []u8, transport: Transport, look: ^Look) -> (is_done, is_refused: bool) {
	rest := bytes
	for len(rest) >= 16 {
		length := int(endian.unchecked_get_u32le(rest))
		kind := endian.unchecked_get_u16le(rest[4:])
		if length < 16 || length > len(rest) do return true, false
		if kind == 3 do return true, false // NLMSG_DONE
		if kind == 2 do return true, true // NLMSG_ERROR
		if row := rest[16:length]; len(row) >= DIAG_ROW do parse_diag_row(row, transport, look)
		rest = rest[min(len(rest), (length + 3) & ~int(3)):]
	}
	return false, false
}

@(private = "file")
parse_diag_row :: proc(row: []u8, transport: Transport, look: ^Look) {
	is_v6 := row[0] == 10
	if !is_v6 && row[0] != 2 do return
	s := Seen{transport = transport, local_port = endian.unchecked_get_u16be(row[4:]), remote_port = endian.unchecked_get_u16be(row[6:])}
	s.uid = endian.unchecked_get_u32le(row[64:])
	s.inode = u64(endian.unchecked_get_u32le(row[68:]))
	if transport == .TCP && row[1] == TCP_LISTEN {
		if len(look.listening) < LOOK_MAX do look.listening[{s.local_port, .TCP}] = true
		return
	}
	if s.remote_port == 0 do return
	a, b: [16]u8
	copy(a[:], row[8:24])
	copy(b[:], row[24:40])
	s.local = is_v6 ? address_v6(a) : address_v4(a[0], a[1], a[2], a[3])
	s.remote = is_v6 ? address_v6(b) : address_v4(b[0], b[1], b[2], b[3])
	rest := row[DIAG_ROW:]
	for len(rest) >= 4 {
		length, kind := int(endian.unchecked_get_u16le(rest)), endian.unchecked_get_u16le(rest[2:])
		if length < 4 || length > len(rest) do break
		// tcp_info: bytes_acked and bytes_received. A kernel before 4.1 doesn't have them.
		if kind == 2 && length >= 4 + 136 {
			s.out, s.inn = endian.unchecked_get_u64le(rest[4 + 120:]), endian.unchecked_get_u64le(rest[4 + 128:])
			s.is_counted = true
		}
		rest = rest[min(len(rest), (length + 3) & ~int(3)):]
	}
	look_add(look, s)
}

// ── Packets ──

Packet :: struct {
	from, to:           Address,
	from_port, to_port: u16,
	transport:          Transport,
	body:               []u8,
}

// What a capture calls its first layer.
LINK_NULL :: 0
LINK_ETHERNET :: 1
LINK_RAW_BSD :: 12
LINK_RAW_OPENBSD :: 14
LINK_RAW :: 101
LINK_LOOP :: 108
LINK_COOKED :: 113
LINK_RADIOTAP :: 127
LINK_PKTAP :: 149
LINK_PKTAP_FILE :: 258
LINK_COOKED2 :: 276

// Who talks with whom, and what is said. ok: it is TCP or UDP, and has its ports.
parse_packet :: proc(bytes: []u8, link: i32) -> (p: Packet, ok: bool) {
	l := packet_take_apart(bytes, link, false)
	e := packet_ends(&l) or_return
	return {e.from, e.to, e.from_port, e.to_port, e.transport, part_bytes(bytes, l.payload)}, true
}
