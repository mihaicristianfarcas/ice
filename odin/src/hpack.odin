package ice

import "core:strings"

// HPACK (RFC 7541): how HTTP/2 writes headers. Most of them only point into a table of the ones sent before, so a single block
// that is missed or read wrongly makes every later one wrong too.

HPACK_TABLE_SIZE :: 4_096 // what both sides start with. The sender announces another one inside a block
HPACK_TABLE_MAX :: 256 * 1024 // browsers announce 64 KB. Nobody was seen going further than that
// Enough for what any server accepts. One byte can stand for a header of thousands, so the result needs a limit of its own.
// What is past it is left out, and the table is kept up to date all the same.
HPACK_LIST_MAX :: 256 * 1024

@(private = "file")
Hpack_Entry :: struct { name, value: string, size: int }

// What one side has sent.
Hpack_Table :: struct {
	entries: [dynamic]Hpack_Entry, // oldest first, so that adding is cheap
	first:   int, // what is before it has been dropped already
	size:    int,
	limit:   int,
}

hpack_table_make :: proc() -> Hpack_Table { return {limit = HPACK_TABLE_SIZE} }

hpack_table_free :: proc(t: ^Hpack_Table) {
	hpack_shrink(t, 0)
	delete(t.entries)
	t^ = {}
}

hpack_count :: proc(t: ^Hpack_Table) -> int { return len(t.entries) - t.first }

@(private = "file")
hpack_shrink :: proc(t: ^Hpack_Table, target: int) {
	for t.size > max(target, 0) && t.first < len(t.entries) {
		e := t.entries[t.first]
		t.size -= e.size
		delete(e.name)
		delete(e.value)
		t.first += 1
	}
	if t.first == len(t.entries) {
		clear(&t.entries)
		t.first = 0
	} else if t.first > 64 && t.first > len(t.entries) / 2 {
		remove_range(&t.entries, 0, t.first)
		t.first = 0
	}
}

// `length` is what the name and the value took as bytes. The standard adds 32 to each.
@(private = "file")
hpack_add :: proc(t: ^Hpack_Table, name, value: string, length: int) {
	size := length + 32
	// The name can be that of an entry which is about to go.
	entry := Hpack_Entry{strings.clone(name), strings.clone(value), size}
	hpack_shrink(t, t.limit - size)
	// One that is larger than the whole table empties it, and isn't kept.
	if size > t.limit {
		delete(entry.name)
		delete(entry.value)
		return
	}
	append(&t.entries, entry)
	t.size += size
}

@(private = "file")
hpack_find :: proc(t: ^Hpack_Table, index: int) -> (h: Header, ok: bool) {
	if index <= 0 do return
	if index <= len(HPACK_STATIC) do return HPACK_STATIC[index - 1], true
	at := len(t.entries) - (index - len(HPACK_STATIC))
	if at < t.first do return
	return {t.entries[at].name, t.entries[at].value}, true
}

// Not ok when the block can't be read. The table is of no use from then on. The headers live in `allocator`.
hpack_decode :: proc(block: []u8, table: ^Hpack_Table, allocator := context.temp_allocator) -> (headers: [dynamic]Header, ok: bool) {
	headers.allocator = allocator
	rest, length := block, 0
	keep :: proc(headers: ^[dynamic]Header, length: ^int, h: Header) {
		length^ += len(h.name) + len(h.value) + 32
		if length^ <= HPACK_LIST_MAX do append(headers, Header{strings.clone(h.name, headers.allocator), strings.clone(h.value, headers.allocator)})
	}
	for len(rest) > 0 {
		b := rest[0]
		switch {
		case b & 0x80 != 0: // one that was sent before
			index := hpack_number(&rest, 7) or_return
			keep(&headers, &length, hpack_find(table, index) or_return)
		case b & 0xe0 == 0x20:
			limit := hpack_number(&rest, 5) or_return
			if limit > HPACK_TABLE_MAX do return
			table.limit = limit
			hpack_shrink(table, limit)
		case: // a new one, which joins the table when its first bits are 01
			joins := b & 0xc0 == 0x40
			index := hpack_number(&rest, joins ? 6 : 4) or_return
			h: Header
			name_length, value_length: int
			if index == 0 {
				h.name, name_length = hpack_text(&rest) or_return
			} else {
				h.name = (hpack_find(table, index) or_return).name
				name_length = len(h.name)
			}
			h.value, value_length = hpack_text(&rest) or_return
			keep(&headers, &length, h)
			if joins do hpack_add(table, h.name, h.value, name_length + value_length)
		}
	}
	return headers, true
}

// The first byte holds `bits` of it. When they are all ones, the rest follows seven bits at a time.
@(private = "file")
hpack_number :: proc(rest: ^[]u8, bits: uint) -> (n: int, ok: bool) {
	if len(rest) == 0 do return
	mask := 1 << bits - 1
	n = int(rest[0]) & mask
	rest^ = rest[1:]
	if n < mask do return n, true
	for shift := uint(0); shift <= 28 && len(rest) > 0; shift += 7 {
		b := rest[0]
		rest^ = rest[1:]
		n += int(b & 0x7f) << shift
		if b < 0x80 do return n, true
	}
	return 0, false
}

// The length is that of the bytes, which can differ from the text's when they aren't UTF-8.
@(private = "file")
hpack_text :: proc(rest: ^[]u8) -> (text: string, length: int, ok: bool) {
	if len(rest) == 0 do return
	is_packed := rest[0] & 0x80 != 0
	count := hpack_number(rest, 7) or_return
	if count > len(rest) do return
	part := rest[:count]
	rest^ = rest[count:]
	if !is_packed do return valid_text(part, context.temp_allocator), count, true
	plain := huffman_decode(part) or_return
	return valid_text(plain, context.temp_allocator), len(plain), true
}

// ── Writing, for the tests ──

// Every header in full, without the table.
hpack_encode :: proc(to: ^[dynamic]u8, headers: []Header) {
	next: for h in headers {
		for s, i in HPACK_STATIC do if s == h {
			hpack_encode_number(to, i + 1, 7, 0x80)
			continue next
		}
		index := 0
		#reverse for s, i in HPACK_STATIC do if s.name == h.name do index = i + 1
		hpack_encode_number(to, index, 4, 0)
		if index == 0 do hpack_encode_text(to, h.name)
		hpack_encode_text(to, h.value)
	}
}

hpack_encode_number :: proc(to: ^[dynamic]u8, value: int, bits: uint, first: u8) {
	mask := 1 << bits - 1
	if value < mask { append(to, first | u8(value)); return }
	append(to, first | u8(mask))
	rest := value - mask
	for ; rest >= 128; rest /= 128 do append(to, u8(rest % 128 + 128))
	append(to, u8(rest))
}

hpack_encode_text :: proc(to: ^[dynamic]u8, text: string) {
	hpack_encode_number(to, len(text), 7, 0)
	append(to, text)
}

// ── The code its letters are written in (appendix B) ──

@(private = "file")
Huffman_Node :: struct { next: [2]i16, symbol: i16 } // 0: there is none, because nothing leads back to the start

@(private = "file")
huffman_nodes: [600]Huffman_Node

@(private = "file", init)
huffman_plant :: proc "contextless" () {
	count: i16 = 1
	huffman_nodes[0].symbol = -1
	for code, symbol in HUFFMAN_CODES {
		at: i16
		for shift := int(code[1]) - 1; shift >= 0; shift -= 1 {
			bit := code[0] >> uint(shift) & 1
			next := huffman_nodes[at].next[bit]
			if next == 0 {
				next = count
				count += 1
				huffman_nodes[next].symbol = -1
				huffman_nodes[at].next[bit] = next
			}
			at = next
		}
		huffman_nodes[at].symbol = i16(symbol)
	}
}

// Not ok for a sequence that stands for nothing.
@(private = "file")
huffman_decode :: proc(bytes: []u8) -> (out: []u8, ok: bool) {
	plain := make([dynamic]u8, 0, len(bytes) * 8 / 5 + 1, context.temp_allocator)
	at: i16
	unused := 0
	for b in bytes do for shift := 7; shift >= 0; shift -= 1 {
		at = huffman_nodes[at].next[b >> uint(shift) & 1]
		if at == 0 do return
		unused += 1
		if huffman_nodes[at].symbol < 0 do continue
		append(&plain, u8(huffman_nodes[at].symbol))
		at, unused = 0, 0
	}
	// The last byte is filled up with ones.
	return plain[:], unused < 8
}

// Appendix A.
@(private = "file", rodata)
HPACK_STATIC := [61]Header{
	{":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"},
	{":path", "/index.html"}, {":scheme", "http"}, {":scheme", "https"}, {":status", "200"},
	{":status", "204"}, {":status", "206"}, {":status", "304"}, {":status", "400"},
	{":status", "404"}, {":status", "500"}, {"accept-charset", ""}, {"accept-encoding", "gzip, deflate"},
	{"accept-language", ""}, {"accept-ranges", ""}, {"accept", ""}, {"access-control-allow-origin", ""},
	{"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
	{"content-disposition", ""}, {"content-encoding", ""}, {"content-language", ""}, {"content-length", ""},
	{"content-location", ""}, {"content-range", ""}, {"content-type", ""}, {"cookie", ""},
	{"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""},
	{"from", ""}, {"host", ""}, {"if-match", ""}, {"if-modified-since", ""},
	{"if-none-match", ""}, {"if-range", ""}, {"if-unmodified-since", ""}, {"last-modified", ""},
	{"link", ""}, {"location", ""}, {"max-forwards", ""}, {"proxy-authenticate", ""},
	{"proxy-authorization", ""}, {"range", ""}, {"referer", ""}, {"refresh", ""},
	{"retry-after", ""}, {"server", ""}, {"set-cookie", ""}, {"strict-transport-security", ""},
	{"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""}, {"via", ""},
	{"www-authenticate", ""},
}

// What stands for each byte, and how many bits of it there are.
@(private = "file", rodata)
HUFFMAN_CODES := [256][2]u32{
	{0x1ff8, 13}, {0x7fffd8, 23}, {0xfffffe2, 28}, {0xfffffe3, 28}, {0xfffffe4, 28}, {0xfffffe5, 28}, {0xfffffe6, 28}, {0xfffffe7, 28},
	{0xfffffe8, 28}, {0xffffea, 24}, {0x3ffffffc, 30}, {0xfffffe9, 28}, {0xfffffea, 28}, {0x3ffffffd, 30}, {0xfffffeb, 28}, {0xfffffec, 28},
	{0xfffffed, 28}, {0xfffffee, 28}, {0xfffffef, 28}, {0xffffff0, 28}, {0xffffff1, 28}, {0xffffff2, 28}, {0x3ffffffe, 30}, {0xffffff3, 28},
	{0xffffff4, 28}, {0xffffff5, 28}, {0xffffff6, 28}, {0xffffff7, 28}, {0xffffff8, 28}, {0xffffff9, 28}, {0xffffffa, 28}, {0xffffffb, 28},
	{0x14, 6}, {0x3f8, 10}, {0x3f9, 10}, {0xffa, 12}, {0x1ff9, 13}, {0x15, 6}, {0xf8, 8}, {0x7fa, 11},
	{0x3fa, 10}, {0x3fb, 10}, {0xf9, 8}, {0x7fb, 11}, {0xfa, 8}, {0x16, 6}, {0x17, 6}, {0x18, 6},
	{0x0, 5}, {0x1, 5}, {0x2, 5}, {0x19, 6}, {0x1a, 6}, {0x1b, 6}, {0x1c, 6}, {0x1d, 6},
	{0x1e, 6}, {0x1f, 6}, {0x5c, 7}, {0xfb, 8}, {0x7ffc, 15}, {0x20, 6}, {0xffb, 12}, {0x3fc, 10},
	{0x1ffa, 13}, {0x21, 6}, {0x5d, 7}, {0x5e, 7}, {0x5f, 7}, {0x60, 7}, {0x61, 7}, {0x62, 7},
	{0x63, 7}, {0x64, 7}, {0x65, 7}, {0x66, 7}, {0x67, 7}, {0x68, 7}, {0x69, 7}, {0x6a, 7},
	{0x6b, 7}, {0x6c, 7}, {0x6d, 7}, {0x6e, 7}, {0x6f, 7}, {0x70, 7}, {0x71, 7}, {0x72, 7},
	{0xfc, 8}, {0x73, 7}, {0xfd, 8}, {0x1ffb, 13}, {0x7fff0, 19}, {0x1ffc, 13}, {0x3ffc, 14}, {0x22, 6},
	{0x7ffd, 15}, {0x3, 5}, {0x23, 6}, {0x4, 5}, {0x24, 6}, {0x5, 5}, {0x25, 6}, {0x26, 6},
	{0x27, 6}, {0x6, 5}, {0x74, 7}, {0x75, 7}, {0x28, 6}, {0x29, 6}, {0x2a, 6}, {0x7, 5},
	{0x2b, 6}, {0x76, 7}, {0x2c, 6}, {0x8, 5}, {0x9, 5}, {0x2d, 6}, {0x77, 7}, {0x78, 7},
	{0x79, 7}, {0x7a, 7}, {0x7b, 7}, {0x7ffe, 15}, {0x7fc, 11}, {0x3ffd, 14}, {0x1ffd, 13}, {0xffffffc, 28},
	{0xfffe6, 20}, {0x3fffd2, 22}, {0xfffe7, 20}, {0xfffe8, 20}, {0x3fffd3, 22}, {0x3fffd4, 22}, {0x3fffd5, 22}, {0x7fffd9, 23},
	{0x3fffd6, 22}, {0x7fffda, 23}, {0x7fffdb, 23}, {0x7fffdc, 23}, {0x7fffdd, 23}, {0x7fffde, 23}, {0xffffeb, 24}, {0x7fffdf, 23},
	{0xffffec, 24}, {0xffffed, 24}, {0x3fffd7, 22}, {0x7fffe0, 23}, {0xffffee, 24}, {0x7fffe1, 23}, {0x7fffe2, 23}, {0x7fffe3, 23},
	{0x7fffe4, 23}, {0x1fffdc, 21}, {0x3fffd8, 22}, {0x7fffe5, 23}, {0x3fffd9, 22}, {0x7fffe6, 23}, {0x7fffe7, 23}, {0xffffef, 24},
	{0x3fffda, 22}, {0x1fffdd, 21}, {0xfffe9, 20}, {0x3fffdb, 22}, {0x3fffdc, 22}, {0x7fffe8, 23}, {0x7fffe9, 23}, {0x1fffde, 21},
	{0x7fffea, 23}, {0x3fffdd, 22}, {0x3fffde, 22}, {0xfffff0, 24}, {0x1fffdf, 21}, {0x3fffdf, 22}, {0x7fffeb, 23}, {0x7fffec, 23},
	{0x1fffe0, 21}, {0x1fffe1, 21}, {0x3fffe0, 22}, {0x1fffe2, 21}, {0x7fffed, 23}, {0x3fffe1, 22}, {0x7fffee, 23}, {0x7fffef, 23},
	{0xfffea, 20}, {0x3fffe2, 22}, {0x3fffe3, 22}, {0x3fffe4, 22}, {0x7ffff0, 23}, {0x3fffe5, 22}, {0x3fffe6, 22}, {0x7ffff1, 23},
	{0x3ffffe0, 26}, {0x3ffffe1, 26}, {0xfffeb, 20}, {0x7fff1, 19}, {0x3fffe7, 22}, {0x7ffff2, 23}, {0x3fffe8, 22}, {0x1ffffec, 25},
	{0x3ffffe2, 26}, {0x3ffffe3, 26}, {0x3ffffe4, 26}, {0x7ffffde, 27}, {0x7ffffdf, 27}, {0x3ffffe5, 26}, {0xfffff1, 24}, {0x1ffffed, 25},
	{0x7fff2, 19}, {0x1fffe3, 21}, {0x3ffffe6, 26}, {0x7ffffe0, 27}, {0x7ffffe1, 27}, {0x3ffffe7, 26}, {0x7ffffe2, 27}, {0xfffff2, 24},
	{0x1fffe4, 21}, {0x1fffe5, 21}, {0x3ffffe8, 26}, {0x3ffffe9, 26}, {0xffffffd, 28}, {0x7ffffe3, 27}, {0x7ffffe4, 27}, {0x7ffffe5, 27},
	{0xfffec, 20}, {0xfffff3, 24}, {0xfffed, 20}, {0x1fffe6, 21}, {0x3fffe9, 22}, {0x1fffe7, 21}, {0x1fffe8, 21}, {0x7ffff3, 23},
	{0x3fffea, 22}, {0x3fffeb, 22}, {0x1ffffee, 25}, {0x1ffffef, 25}, {0xfffff4, 24}, {0xfffff5, 24}, {0x3ffffea, 26}, {0x7ffff4, 23},
	{0x3ffffeb, 26}, {0x7ffffe6, 27}, {0x3ffffec, 26}, {0x3ffffed, 26}, {0x7ffffe7, 27}, {0x7ffffe8, 27}, {0x7ffffe9, 27}, {0x7ffffea, 27},
	{0x7ffffeb, 27}, {0xffffffe, 28}, {0x7ffffec, 27}, {0x7ffffed, 27}, {0x7ffffee, 27}, {0x7ffffef, 27}, {0x7fffff0, 27}, {0x3ffffee, 26},
}
