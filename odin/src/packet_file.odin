package ice

import "core:container/queue"
import "core:encoding/endian"
import "core:os"
import "core:strings"
import "core:sync"

// Recordings as files that Wireshark and tcpdump read and write as well: .pcap, and .pcapng, which can hold packets of
// different networks. The files can come from anybody and can be larger than the memory, so only the last packets are
// taken, and what is damaged ends the reading there.

PACKET_FILE_PACKET_MAX :: 16 * 1024 * 1024 // no network has larger ones, so the file is damaged

// In the words of the Swift app, except that a .pcapng file is fine here.
PACKET_FILE_OTHER :: "It isn’t a .pcap file."
PACKET_FILE_CUT :: "The beginning of the .pcap file is missing."
PACKET_FILE_EMPTY :: "There are no packets to save."
PACKET_FILE_MIXED :: "Packets from different kinds of networks only fit together into a .pcapng file."

Packet_File :: struct {
	packets: []Captured, // owned by the caller, see `packet_file_free`. With number 0
	skipped: int, // how many came before them
	first:   Moment, // when the first of all was
}

packet_file_free :: proc(f: ^Packet_File) { wire_free(f) }

// Bytes that are here already, or a file, of which a piece is read at a time.
Byte_Source :: struct {
	bytes: []u8,
	file:  ^os.File,
	size:  i64,
	start: i64, // where in the file `bytes` begins
	room:  [dynamic]u8,
}

@(private = "file")
PIECE :: 1024 * 1024

@(private = "file")
source_at :: proc(s: ^Byte_Source, at: i64, count: int) -> (bytes: []u8, ok: bool) {
	if at < 0 || at + i64(count) > s.size do return
	if at < s.start || at + i64(count) > s.start + i64(len(s.bytes)) {
		if s.file == nil do return
		resize(&s.room, int(min(i64(max(count, PIECE)), s.size - at)))
		got := 0
		for got < len(s.room) {
			n, err := os.read_at(s.file, s.room[got:], at + i64(got))
			if n <= 0 || err != nil do break
			got += n
		}
		s.bytes, s.start = s.room[:got], at
		if got < count do return // somebody made it shorter
	}
	return s.bytes[at - s.start:][:count], true
}

// The last packets of a file, as many as `count_max` and `bytes_max` allow. It gives up when `is_over` becomes true.
packet_file_open :: proc(path: string, count_max, bytes_max: int, is_over: ^bool = nil) -> (f: Packet_File, problem: string) {
	file, err := os.open(path)
	if err != nil do return {}, os.error_string(err)
	defer os.close(file)
	size, size_err := os.file_size(file)
	if size_err != nil do return {}, os.error_string(size_err)
	s := Byte_Source{file = file, size = size}
	defer delete(s.room)
	return packet_file_read(&s, count_max, bytes_max, is_over)
}

packet_file_parse :: proc(bytes: []u8, count_max := max(int), bytes_max := max(int)) -> (f: Packet_File, problem: string) {
	s := Byte_Source{bytes = bytes, size = i64(len(bytes))}
	return packet_file_read(&s, count_max, bytes_max)
}

// Where a packet is, until it is clear that it belongs to the last ones.
@(private = "file")
Place :: struct { at: i64, moment: Moment, length: int, wire: u32, link, network: i32 }

@(private = "file")
Network :: struct { link: i32, name: string, ticks: f64, begins: f64 }
@(private = "file")
NETWORKS_MAX :: 4_096

@(private = "file")
Reading :: struct {
	source:               ^Byte_Source,
	places:               queue.Queue(Place),
	bytes:                int,
	count_max, bytes_max: int,
	skipped:              int,
	first:                Moment,
	networks:             [dynamic]Network,
	is_over:              ^bool,
	turns:                int,
}

@(private = "file")
packet_file_read :: proc(s: ^Byte_Source, count_max, bytes_max: int, is_over: ^bool = nil) -> (f: Packet_File, problem: string) {
	head, ok := source_at(s, 0, 4)
	if !ok do return {}, PACKET_FILE_CUT
	r := Reading{source = s, count_max = count_max, bytes_max = bytes_max, is_over = is_over}
	defer {
		queue.destroy(&r.places)
		for n in r.networks do delete(n.name)
		delete(r.networks)
	}
	switch endian.unchecked_get_u32le(head) {
	case 0xa1b2_c3d4: problem = pcap_places(&r, .Little, 1e6)
	case 0xd4c3_b2a1: problem = pcap_places(&r, .Big, 1e6)
	case 0xa1b2_3c4d: problem = pcap_places(&r, .Little, 1e9)
	case 0x4d3c_b2a1: problem = pcap_places(&r, .Big, 1e9)
	case NG_SECTION: problem = pcapng_places(&r)
	case: problem = PACKET_FILE_OTHER
	}
	if problem != "" do return

	packets := make([dynamic]Captured, 0, queue.len(r.places))
	for i in 0 ..< queue.len(r.places) {
		p := queue.get(&r.places, i)
		bytes := source_at(s, p.at, p.length) or_break
		c := Captured{at = p.moment, size = int(p.wire), link = p.link, bytes = make([]u8, len(bytes))}
		copy(c.bytes, bytes)
		if p.network >= 0 && r.networks[p.network].name != "" do c.network = strings.clone(r.networks[p.network].name)
		append(&packets, c)
	}
	shrink(&packets)
	return {packets[:], r.skipped, r.first}, ""
}

// False when nobody wants the file any more.
@(private = "file")
place_add :: proc(r: ^Reading, p: Place) -> bool {
	if r.skipped == 0 && queue.len(r.places) == 0 do r.first = p.moment
	queue.push_back(&r.places, p)
	r.bytes += p.length
	for queue.len(r.places) > r.count_max || r.bytes > r.bytes_max && queue.len(r.places) > 1 {
		r.bytes -= queue.pop_front(&r.places).length
		r.skipped += 1
	}
	r.turns += 1
	return r.turns % 4_096 != 0 || !is_unwanted(r)
}

@(private = "file")
is_unwanted :: proc(r: ^Reading) -> bool { return r.is_over != nil && sync.atomic_load(r.is_over) }

@(private = "file")
pcap_places :: proc(r: ^Reading, order: endian.Byte_Order, ticks: f64) -> (problem: string) {
	head, ok := source_at(r.source, 0, 24)
	if !ok do return PACKET_FILE_CUT
	link := i32(number(head, 20, order) & 0xffff) // the rest says how long the checksums are
	at := i64(24)
	for {
		h := source_at(r.source, at, 16) or_break
		length := number(h, 8, order)
		if length > PACKET_FILE_PACKET_MAX || at + 16 + i64(length) > r.source.size do break
		moment := f64(number(h, 0, order)) + f64(number(h, 4, order)) / ticks
		if !place_add(r, {at + 16, moment, int(length), number(h, 12, order), link, -1}) do break
		at += 16 + i64(length)
	}
	return ""
}

@(private = "file")
number :: proc(b: []u8, at: int, order: endian.Byte_Order) -> u32 {
	v, _ := endian.get_u32(b[at:], order)
	return v
}
@(private = "file")
number16 :: proc(b: []u8, at: int, order: endian.Byte_Order) -> u16 {
	v, _ := endian.get_u16(b[at:], order)
	return v
}

// The blocks of a .pcapng file. Everything else in there is passed over.
@(private = "file")
NG_SECTION :: u32(0x0a0d_0d0a)
@(private = "file")
NG_NETWORK :: 1
@(private = "file")
NG_SIMPLE_PACKET :: 3
@(private = "file")
NG_PACKET :: 6
@(private = "file")
NG_BYTE_ORDER :: u32(0x1a2b_3c4d)

@(private = "file")
pcapng_places :: proc(r: ^Reading) -> (problem: string) {
	order := endian.Byte_Order.Little
	first_network := 0 // each section counts its networks from 0
	at := i64(0)
	for {
		h := source_at(r.source, at, 12) or_break
		kind := number(h, 0, order)
		if kind == NG_SECTION { // the same from both ends
			switch NG_BYTE_ORDER {
			case number(h, 8, .Little): order = .Little
			case number(h, 8, .Big): order = .Big
			case: return at == 0 ? PACKET_FILE_OTHER : ""
			}
			first_network = len(r.networks)
		}
		size := i64(number(h, 4, order))
		if size < 12 || size % 4 != 0 || at + size > r.source.size do break
		is_known := kind == NG_NETWORK || kind == NG_PACKET || kind == NG_SIMPLE_PACKET
		if is_known {
			// A comment behind a packet can be long, and isn't read.
			b := source_at(r.source, at + 8, int(min(size - 12, kind == NG_NETWORK ? 64 * 1024 : 20))) or_break
			if !pcapng_block(r, kind, b, at + 8, int(size - 12), order, first_network) do break
		}
		at += size
	}
	return at == 0 ? PACKET_FILE_CUT : ""
}

@(private = "file")
pcapng_block :: proc(r: ^Reading, kind: u32, b: []u8, at: i64, size: int, order: endian.Byte_Order, first_network: int) -> bool {
	switch kind {
	case NG_NETWORK:
		if len(b) < 8 || len(r.networks) >= NETWORKS_MAX do return false
		n := Network{link = i32(number16(b, 0, order)), ticks = 1e6}
		rest := b[8:]
		for len(rest) >= 4 {
			option, length := number16(rest, 0, order), int(number16(rest, 2, order))
			if option == 0 || 4 + length > len(rest) do break
			v := rest[4:][:length]
			switch {
			case option == 2 && n.name == "": n.name = visible(string(v), NAME_MAX, context.allocator)
			case option == 9 && length == 1:
				n.ticks = 1
				for _ in 0 ..< min(v[0] & 0x7f, 63) do n.ticks *= v[0] & 0x80 != 0 ? 2 : 10
			case option == 14 && length == 8:
				begins, _ := endian.get_i64(v, order)
				n.begins = f64(begins)
			}
			rest = rest[min(len(rest), 4 + (length + 3) & ~int(3)):]
		}
		append(&r.networks, n)
	case NG_PACKET:
		if len(b) < 20 do return false
		index, length := first_network + int(number(b, 0, order)), int(number(b, 12, order))
		if index >= len(r.networks) || length > min(size - 20, PACKET_FILE_PACKET_MAX) do return false
		n := r.networks[index]
		moment := n.begins + f64(u64(number(b, 4, order)) << 32 | u64(number(b, 8, order))) / n.ticks
		// Nothing is ever that far away, and no sum should have to deal with it.
		return place_add(r, {at + 20, abs(moment) < 1e12 ? moment : 0, length, number(b, 16, order), n.link, i32(index)})
	case NG_SIMPLE_PACKET: // it doesn't say when
		if len(b) < 4 || first_network >= len(r.networks) do return false
		wire := number(b, 0, order)
		return place_add(r, {at + 4, r.first, min(int(wire), size - 4), wire, r.networks[first_network].link, i32(first_network)})
	}
	return true
}

// ── Writing ──

// What files call it. Some systems have numbers of their own for the same thing.
@(private = "file")
link_in_file :: proc(link: i32) -> u32 {
	switch link {
	case LINK_RAW_BSD, LINK_RAW_OPENBSD: return LINK_RAW
	case LINK_PKTAP: return LINK_PKTAP_FILE
	}
	return u32(link)
}

@(private = "file")
put16 :: proc(to: ^[dynamic]u8, v: u16) { append(to, u8(v), u8(v >> 8)) }
@(private = "file")
put32 :: proc(to: ^[dynamic]u8, v: u32) { append(to, u8(v), u8(v >> 8), u8(v >> 16), u8(v >> 24)) }

@(private = "file")
Written_Network :: struct { link: u32, name: string }

// Writes packets one after the other, so that a large recording isn't there twice.
Packet_Writer :: struct {
	is_ng:    bool,
	link:     u32, // of all of them, in a .pcap file
	networks: [dynamic]Written_Network, // names belong to the packets
}

packet_writer_free :: proc(w: ^Packet_Writer) { delete(w.networks) }

packet_writer_begin :: proc(w: ^Packet_Writer, is_ng: bool, link: i32, to: ^[dynamic]u8) {
	w.is_ng, w.link = is_ng, link_in_file(link)
	if is_ng {
		put32(to, NG_SECTION); put32(to, 28); put32(to, NG_BYTE_ORDER)
		put16(to, 1); put16(to, 0)
		put32(to, 0xffff_ffff); put32(to, 0xffff_ffff) // nobody has counted yet how long it gets
		put32(to, 28)
		return
	}
	put32(to, 0xa1b2_c3d4)
	put16(to, 2); put16(to, 4)
	put32(to, 0); put32(to, 0); put32(to, 262_144); put32(to, w.link)
}

packet_writer_add :: proc(w: ^Packet_Writer, c: ^Captured, to: ^[dynamic]u8) -> (problem: string) {
	link := link_in_file(c.link)
	// Files can hold any time, also one this format has no room for.
	micros := u64(clamp(c.at, 0, f64(max(u32))) * 1e6 + 0.5)
	length := u32(len(c.bytes))
	wire := u32(clamp(c.size, int(length), int(max(u32))))
	if !w.is_ng {
		if link != w.link do return PACKET_FILE_MIXED
		put32(to, u32(min(micros / 1_000_000, u64(max(u32))))); put32(to, u32(micros % 1_000_000))
		put32(to, length); put32(to, wire)
		append(to, ..c.bytes)
		return ""
	}
	index := -1
	for n, i in w.networks do if n.link == link && n.name == c.network do index = i
	if index < 0 {
		index = len(w.networks)
		append(&w.networks, Written_Network{link, c.network})
		name := c.network[:min(len(c.network), NAME_MAX)]
		room := (len(name) + 3) / 4 * 4
		size := u32(20 + (name != "" ? 4 + room + 4 : 0))
		put32(to, NG_NETWORK); put32(to, size)
		put16(to, u16(link)); put16(to, 0); put32(to, 262_144)
		if name != "" {
			put16(to, 2); put16(to, u16(len(name)))
			append(to, name)
			for _ in len(name) ..< room do append(to, 0)
			put32(to, 0)
		}
		put32(to, size)
	}
	room := (len(c.bytes) + 3) / 4 * 4
	put32(to, NG_PACKET); put32(to, u32(32 + room))
	put32(to, u32(index)); put32(to, u32(micros >> 32)); put32(to, u32(micros))
	put32(to, length); put32(to, wire)
	append(to, ..c.bytes)
	for _ in len(c.bytes) ..< room do append(to, 0)
	put32(to, u32(32 + room))
	return ""
}

// Beside the old file, which stays until the new one is whole. The name decides which kind it becomes.
packet_file_save :: proc(path: string, packets: []^Packet_Row, is_over: ^bool = nil) -> (problem: string) {
	if len(packets) == 0 do return PACKET_FILE_EMPTY
	fresh := strings.concatenate({path, ".new"})
	defer delete(fresh)
	os.remove(fresh)
	file, err := os.open(fresh, {.Write, .Create, .Excl}, PRIVATE)
	if err != nil do return os.error_string(err)
	w: Packet_Writer
	defer packet_writer_free(&w)
	bytes: [dynamic]u8
	defer delete(bytes)
	packet_writer_begin(&w, strings.has_suffix(strings.to_lower(path, context.temp_allocator), ".pcapng"), packets[0].link, &bytes)
	for p, i in packets {
		problem = packet_writer_add(&w, p, &bytes)
		if problem != "" do break
		if len(bytes) < PIECE && i < len(packets) - 1 do continue
		if n, write_err := os.write(file, bytes[:]); write_err != nil || n != len(bytes) {
			problem = write_err != nil ? os.error_string(write_err) : "There is no room left."
			break
		}
		clear(&bytes)
		if is_over != nil && sync.atomic_load(is_over) { problem = "Ice was closed."; break }
	}
	if sync_err := os.sync(file); sync_err != nil && problem == "" do problem = os.error_string(sync_err)
	os.close(file)
	if problem == "" do if rename_err := os.rename(fresh, path); rename_err != nil do problem = os.error_string(rename_err)
	if problem != "" do os.remove(fresh)
	return
}
