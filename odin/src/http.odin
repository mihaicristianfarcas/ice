package ice

import "core:bytes"
import "core:fmt"
import "core:strings"
import "core:sync"
import "core:unicode/utf8"

// The words of HTTP/1.1 and of a WebSocket. `traffic.odin` follows a connection with them.

HTTP_HEAD_MAX :: 64 * 1024
HTTP_LINE_MAX :: 8 * 1024
HTTP_HEADERS_MAX :: 1_000 // what comes after them is left out
HTTP_OPENING_MAX :: 16 * 1024
WS_SHOWN_MAX :: 8_192 // kept of a WebSocket message

@(rodata)
HTTP_METHODS := [?]string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "CONNECT ", "TRACE "}

// The first line and the headers of a message, up to the empty line that ends them.
Http_Head :: struct {
	first:   [3]string, // method, path and version, or version, status and reason
	headers: []Header,
	length:  int, // where the body begins
}

http_looks_like_request :: proc(b: []u8) -> bool {
	for m in HTTP_METHODS do if bytes.has_prefix(b, transmute([]u8)m) do return true
	return false
}

http_looks_like_answer :: proc(b: []u8) -> bool { return strings.has_prefix(string(b), "HTTP/") }

// Digits and nothing else: "-1", "+5" and "1_000" are numbers for a language, and no server means them.
http_number :: proc(text: string, base := 10) -> (n: int, ok: bool) {
	if text == "" do return
	for i in 0 ..< len(text) {
		d := hex_digit(text[i])
		if d < 0 || d >= base || n > (max(int) - d) / base do return 0, false
		n = n * base + d
	}
	return n, true
}

// The first header with this name, "" when there is none.
http_header :: proc(headers: []Header, name: string) -> string {
	for h in headers do if len(h.name) == len(name) && strings.equal_fold(h.name, name) do return h.value
	return ""
}

// `b` ends where the empty line begins. It can also be one that isn't whole, and is read as far as it goes. Everything in
// it is allocated on its own, so an exchange can take it over.
http_head_parse :: proc(b: []u8, length: int, allocator := context.allocator) -> (head: Http_Head, ok: bool) {
	text := string(b)
	if !utf8.valid_string(text) {
		// From before everybody wrote UTF-8.
		western := strings.builder_make(0, len(b) + len(b) / 2, context.temp_allocator)
		for c in b do strings.write_rune(&western, rune(c))
		text = strings.to_string(western)
	}
	end := strings.index(text, "\r\n")
	line, rest := end < 0 ? text : text[:end], end < 0 ? "" : text[end + 2:]
	parts: [3]string
	for &p, i in parts {
		line = strings.trim_left(line, " ")
		space := i < 2 ? strings.index_byte(line, ' ') : -1
		p, line = space < 0 ? line : line[:space], space < 0 ? "" : line[space + 1:]
	}
	if parts[1] == "" do return
	for p, i in parts do head.first[i] = strings.clone(p, allocator)
	headers := make([dynamic]Header, allocator)
	for row in strings.split_iterator(&rest, "\r\n") {
		colon := strings.index_byte(row, ':')
		if colon < 0 do continue
		if len(headers) == HTTP_HEADERS_MAX do break
		append(&headers, Header{strings.clone(strings.trim(row[:colon], " \t"), allocator), strings.clone(strings.trim(row[colon + 1:], " \t"), allocator)})
	}
	shrink(&headers)
	head.headers, head.length = headers[:], length
	return head, true
}

// The first bytes of a connection, read for where it goes. The head lives in `allocator`. `wants_more`: it began like a
// request, and isn't whole yet. After HTTP_OPENING_MAX bytes it is read as far as it goes.
http_opening_parse :: proc(b: []u8, allocator := context.temp_allocator) -> (head: Http_Head, ok, wants_more: bool) {
	if !http_looks_like_request(b) {
		for m in HTTP_METHODS do if len(b) < len(m) && strings.has_prefix(m, string(b)) do return {}, false, true
		return
	}
	end := bytes.index(b[:min(len(b), HTTP_HEAD_MAX)], []u8{'\r', '\n', '\r', '\n'})
	if end < 0 && len(b) < HTTP_OPENING_MAX do return {}, false, true
	if end < 0 do head, ok = http_head_parse(b[:min(len(b), HTTP_HEAD_MAX)], len(b), allocator)
	else do head, ok = http_head_parse(b[:end], end + 4, allocator)
	return
}

// The name in the Host header, without the port: a rule for example.com also means example.com:8080. Part of the head.
http_host_name :: proc(head: Http_Head) -> string {
	host := http_header(head.headers, "host")
	if strings.has_prefix(host, "[") {
		end := strings.index_byte(host, ']')
		return end < 0 ? "" : host[1:end]
	}
	colon := strings.last_index_byte(host, ':')
	if colon < 0 || strings.contains(host[:colon], ":") do return host
	for c in transmute([]u8)host[colon + 1:] do if c < '0' || c > '9' do return host
	return host[:colon]
}

// What a browser would call it.
exchange_address :: proc(e: ^Exchange, allocator := context.temp_allocator) -> string {
	if e.host == "" do return strings.clone(e.path, allocator)
	return strings.concatenate({e.is_decrypted ? "https://" : "http://", e.host, e.path}, allocator)
}

// ── Bodies ──

// How much of the bodies of requests and answers may wait in memory, for all connections together. Past it, bodies are only
// counted. The apps on a computer can have hundreds of connections open, and every one of them can carry a video.
Body_Room :: struct { left: int } // atomic

BODY_MAX :: 262_144 // kept of each body
BODY_ROOM_MAX :: 32 * 1024 * 1024

body_room := Body_Room{BODY_ROOM_MAX}

room_take :: proc(room: ^Body_Room, wanted: int) -> int {
	left := sync.atomic_load(&room.left)
	for {
		got := min(wanted, max(left, 0))
		if got <= 0 do return 0
		now, is_mine := sync.atomic_compare_exchange_weak(&room.left, left, left - got)
		if is_mine do return got
		left = now
	}
}

room_give_back :: proc(room: ^Body_Room, count: int) { if count > 0 do sync.atomic_add(&room.left, count) }

// The beginning of a body, and how long all of it was.
Kept_Body :: struct {
	bytes:  [dynamic]u8,
	total:  int,
	is_cut: bool, // what comes after a gap would be read as if there were none
}

kept_add :: proc(k: ^Kept_Body, bytes: []u8, limit: int, room: ^Body_Room) {
	k.total += len(bytes)
	if k.is_cut || len(bytes) == 0 do return
	got := room_take(room, min(len(bytes), limit - len(k.bytes)))
	append(&k.bytes, ..bytes[:got])
	k.is_cut = got < len(bytes)
}

// Gives the memory back to the room, and the bytes to the caller, opened when they were packed.
kept_leave :: proc(k: ^Kept_Body, encoding: string, limit: int, room: ^Body_Room) -> (bytes: []u8) {
	room_give_back(room, len(k.bytes))
	if len(k.bytes) == 0 {
		delete(k.bytes)
		k.bytes = nil
		return nil
	}
	if encoding != "" {
		if opened, ok := unpack(k.bytes[:], encoding, limit); ok {
			delete(k.bytes)
			k.bytes = nil
			return opened
		}
	}
	shrink(&k.bytes)
	bytes, k.bytes = k.bytes[:], nil
	return
}

// ── WebSocket messages ──

ws_frame_describe :: proc(opcode: u8, payload: []u8, size: int, is_sent, is_readable: bool, at: Moment) -> Web_Frame {
	kind: string
	switch opcode {
	case 0: kind = "continuation"
	case 1: kind = "text"
	case 2: kind = "binary"
	case 8: kind = "close"
	case 9: kind = "ping"
	case 10: kind = "pong"
	case: kind = fmt.tprintf("0x%x", opcode)
	}
	// The limit can fall inside a letter, which then becomes a mark, and is no reason to show bytes.
	preview := opcode == 1 && is_readable ? valid_text(payload) : hex_dump(payload[:min(len(payload), 256)])
	return {at = at, is_outbound = is_sent, kind = strings.clone(kind), preview = preview, size = size}
}

HEX_DUMP_MAX :: 8_192

// Bytes in rows: where, in hex, and as letters.
hex_dump :: proc(b: []u8, bytes_max := HEX_DUMP_MAX, allocator := context.allocator) -> string {
	shown := b[:min(len(b), bytes_max)]
	text := strings.builder_make(0, len(shown) * 5 + 64, allocator)
	for at := 0; at < len(shown); at += 16 {
		row := shown[at:min(at + 16, len(shown))]
		if at > 0 do strings.write_byte(&text, '\n')
		fmt.sbprintf(&text, "%06x  ", at)
		for i in 0 ..< 16 {
			if i > 0 do strings.write_byte(&text, ' ')
			if i < len(row) do write_hex(&text, row[i])
			else do strings.write_string(&text, "  ")
		}
		strings.write_string(&text, "  |")
		for c in row do strings.write_byte(&text, c >= 0x20 && c < 0x7f ? c : '.')
		strings.write_byte(&text, '|')
	}
	if len(b) > len(shown) do fmt.sbprintf(&text, "\nand %s more", words_bytes(u64(len(b) - len(shown))))
	return strings.to_string(text)
}

write_hex :: proc(b: ^strings.Builder, c: u8) {
	DIGITS := "0123456789abcdef"
	strings.write_byte(b, DIGITS[c >> 4])
	strings.write_byte(b, DIGITS[c & 15])
}
