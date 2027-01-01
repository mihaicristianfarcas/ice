package ice

import "base:runtime"
import "core:fmt"
import "core:strings"

// Follows one HTTP/2 connection as its bytes pass, and hands out every exchange once its answer has ended (RFC 7540).
//
// Bodies go straight from the frame they come in to the stream they belong to, so a frame of 16 MB costs no more memory than one
// of 1 KB. Only headers are put together first.

HTTP2_PREFACE :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
HTTP2_BLOCK_MAX :: 256 * 1024 // more than any server accepts. Without all of a block, none after it can be read
HTTP2_STREAMS_MAX :: 128 // waiting for their answer. With one more, the oldest is forgotten

Http2_Kind :: enum u8 { Data, Headers, Priority, Reset, Settings, Promise, Ping, Go_Away, Window, Continuation }

@(private = "file")
END_STREAM :: 0x01
@(private = "file")
END_HEADERS :: 0x04
@(private = "file")
PADDED :: 0x08
@(private = "file")
PRIORITY :: 0x20

@(private = "file")
Stream :: struct {
	id:              u32,
	at:              Moment,
	method, path:    string,
	host:            string,
	request_headers: [dynamic]Header,
	request_body:    Kept_Body,
	answer_headers:  [dynamic]Header,
	answer_body:     Kept_Body,
	status:          int,
	header_bytes:    int, // a stream can get headers again and again
}

// One direction.
@(private = "file")
Side :: struct {
	table:            Hpack_Table,
	header:           [9]u8, // in front of every frame, as far as it is here
	header_count:     int,
	kind, flags:      u8,
	stream:           u32,
	left, padding:    int, // of this frame: bytes still to come, and how many at the end mean nothing
	padding_is_next:  bool, // how much there is, is the frame's first byte
	frame:            [dynamic]u8, // one that is only read once all of it is here
	block:            [dynamic]u8, // headers that go on in the next frame, for this stream
	block_stream:     u32,
	block_target:     u32, // the stream they belong to. A promise is made on another one
	block_is_promise: bool,
	block_ends:       bool, // the stream ends with them
}

Http2_Session :: struct {
	host:         string,
	is_decrypted: bool,
	body_max:     int,
	room:         ^Body_Room,
	sides:        [2]Side, // sent, received
	greeted:      int, // bytes of the client's greeting that have come, or all of them when there was none
	streams:      [dynamic]Stream, // oldest first
	highest:      u32,
	is_lost:      bool, // something that makes no sense here. Whatever comes after it would be guesswork
}

http2_make :: proc(host: string, is_decrypted: bool, body_max: int, room: ^Body_Room) -> ^Http2_Session {
	s := new(Http2_Session)
	s.host, s.is_decrypted, s.body_max, s.room = strings.clone(host), is_decrypted, body_max, room
	for &side in s.sides do side.table = hpack_table_make()
	return s
}

http2_free :: proc(s: ^Http2_Session) {
	for &side in s.sides do side_free(&side)
	for &stream in s.streams do stream_free(s, &stream)
	delete(s.streams)
	delete(s.host)
	free(s)
}

@(private = "file")
side_free :: proc(side: ^Side) {
	hpack_table_free(&side.table)
	delete(side.frame)
	delete(side.block)
	side^ = {}
}

@(private = "file")
stream_free :: proc(s: ^Http2_Session, stream: ^Stream) {
	delete(kept_leave(&stream.request_body, "", 0, s.room))
	delete(kept_leave(&stream.answer_body, "", 0, s.room))
	wire_free(&stream.method)
	wire_free(&stream.path)
	wire_free(&stream.host)
	wire_free(&stream.request_headers)
	wire_free(&stream.answer_headers)
}

http2_feed :: proc(s: ^Http2_Session, bytes: []u8, is_sent: bool, at: Moment, to: ^[dynamic]Exchange) {
	rest := bytes
	if is_sent do for s.greeted < len(HTTP2_PREFACE) && len(rest) > 0 {
		PREFACE := HTTP2_PREFACE
		if rest[0] != PREFACE[s.greeted] {
			s.greeted = len(HTTP2_PREFACE) // reading began after it
			break
		}
		s.greeted += 1
		rest = rest[1:]
	}
	side := &s.sides[is_sent ? 0 : 1]
	for !s.is_lost {
		if side.header_count < len(side.header) {
			n := copy(side.header[side.header_count:], rest)
			side.header_count += n
			rest = rest[n:]
			if side.header_count < len(side.header) do return
			if !frame_begin(side) { s.is_lost = true; break }
		}
		if side.kind == u8(Http2_Kind.Data) {
			if side.padding_is_next && side.left > 0 {
				if len(rest) == 0 do return
				side.padding, side.padding_is_next = int(rest[0]), false
				side.left -= 1
				rest = rest[1:]
				if side.padding > side.left { s.is_lost = true; break }
			}
			body := rest[:min(len(rest), side.left - side.padding)]
			if stream := stream_find(s, side.stream); stream != nil {
				kept_add(is_sent ? &stream.request_body : &stream.answer_body, body, s.body_max, s.room)
			}
			rest = rest[len(body):]
			side.left -= len(body)
			if side.left == side.padding {
				n := min(len(rest), side.left)
				rest = rest[n:]
				side.left -= n
				side.padding -= n
			}
		} else {
			part := rest[:min(len(rest), side.left)]
			if is_block(side.kind) do append(&side.frame, ..part)
			rest = rest[len(part):]
			side.left -= len(part)
		}
		if side.left > 0 do return
		if !frame_end(s, side, is_sent, at, to) { s.is_lost = true; break }
		side.header_count = 0
	}
	for &x in s.sides do side_free(&x)
}

// The connection has closed. What was asked and never answered to the end is handed out as it is.
http2_finish :: proc(s: ^Http2_Session, at: Moment, to: ^[dynamic]Exchange) {
	for &stream in s.streams do append(to, stream_exchange(s, &stream, at))
	clear(&s.streams)
}

@(private = "file")
is_block :: proc(kind: u8) -> bool { return kind == u8(Http2_Kind.Headers) || kind == u8(Http2_Kind.Promise) || kind == u8(Http2_Kind.Continuation) }

@(private = "file")
frame_begin :: proc(side: ^Side) -> bool {
	h := side.header
	side.left = int(h[0]) << 16 | int(h[1]) << 8 | int(h[2])
	side.kind, side.flags = h[3], h[4]
	side.stream = u32(h[5] & 0x7f) << 24 | u32(h[6]) << 16 | u32(h[7]) << 8 | u32(h[8])
	side.padding = 0
	side.padding_is_next = side.kind == u8(Http2_Kind.Data) && side.flags & PADDED != 0
	clear(&side.frame)
	// A block goes on right after its first frame. Nothing may come between them.
	goes_on := side.kind == u8(Http2_Kind.Continuation)
	if goes_on != (side.block_stream != 0) || goes_on && side.stream != side.block_stream do return false
	return !is_block(side.kind) || side.left + len(side.block) <= HTTP2_BLOCK_MAX
}

// The headers in a frame, without the padding and what comes before them.
@(private = "file")
header_block :: proc(kind, flags: u8, payload: []u8) -> (block: []u8, promised: u32, ok: bool) {
	block = payload
	if kind == u8(Http2_Kind.Continuation) do return block, 0, true
	if flags & PADDED != 0 {
		if len(block) == 0 || int(block[0]) > len(block) - 1 do return nil, 0, false
		block = block[1:len(block) - int(block[0])]
	}
	if kind == u8(Http2_Kind.Promise) {
		if len(block) < 4 do return nil, 0, false
		promised = u32(block[0] & 0x7f) << 24 | u32(block[1]) << 16 | u32(block[2]) << 8 | u32(block[3])
		return block[4:], promised, true
	}
	if flags & PRIORITY != 0 {
		if len(block) < 5 do return nil, 0, false
		block = block[5:]
	}
	return block, 0, true
}

// False when nothing after it can be read.
@(private = "file")
frame_end :: proc(s: ^Http2_Session, side: ^Side, is_sent: bool, at: Moment, to: ^[dynamic]Exchange) -> bool {
	switch Http2_Kind(side.kind) {
	case .Data: if side.flags & END_STREAM != 0 && !is_sent do stream_finish(s, side.stream, at, to)
	case .Reset: stream_finish(s, side.stream, at, to)
	case .Headers, .Promise, .Continuation:
		block, promised := header_block(side.kind, side.flags, side.frame[:]) or_return
		if side.kind != u8(Http2_Kind.Continuation) {
			side.block_is_promise = side.kind == u8(Http2_Kind.Promise)
			side.block_target = side.block_is_promise ? promised : side.stream
			side.block_ends = !side.block_is_promise && side.flags & END_STREAM != 0
		}
		append(&side.block, ..block)
		if side.flags & END_HEADERS == 0 {
			side.block_stream = side.stream
			return side.stream != 0
		}
		side.block_stream = 0
		// A few bytes can stand for a quarter of a megabyte, and one piece of traffic can hold hundreds of such blocks.
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		headers := hpack_decode(side.block[:], &side.table) or_return
		clear(&side.block)
		if cap(side.block) > 16 * 1024 do shrink(&side.block)
		if is_sent || side.block_is_promise do request_add(s, side.block_target, headers[:], at)
		else {
			answer_add(s, side.block_target, headers[:])
			if side.block_ends do stream_finish(s, side.block_target, at, to)
		}
	case .Priority, .Settings, .Ping, .Go_Away, .Window:
	}
	return true
}

// ── Streams ──

@(private = "file")
stream_find :: proc(s: ^Http2_Session, id: u32) -> ^Stream {
	for &stream in s.streams do if stream.id == id do return &stream
	return nil
}

@(private = "file")
headers_add :: proc(stream: ^Stream, to: ^[dynamic]Header, headers: []Header) {
	for h in headers do if !strings.has_prefix(h.name, ":") {
		stream.header_bytes += len(h.name) + len(h.value) + 32
		if stream.header_bytes > HPACK_LIST_MAX do return
		append(to, Header{strings.clone(h.name), strings.clone(h.value)})
	}
}

@(private = "file")
request_add :: proc(s: ^Http2_Session, id: u32, headers: []Header, at: Moment) {
	if stream := stream_find(s, id); stream != nil {
		headers_add(stream, &stream.request_headers, headers) // what comes after the body
		return
	}
	// A stream that ended already can still get headers. It must not begin again.
	if id % 2 == 1 {
		if id <= s.highest do return
		s.highest = id
	}
	if len(s.streams) >= HTTP2_STREAMS_MAX {
		stream_free(s, &s.streams[0])
		ordered_remove(&s.streams, 0)
	}
	stream := Stream{id = id, at = at}
	method, path, host := "UNKNOWN", "/", s.host
	for h in headers do switch h.name {
	case ":method": method = h.value
	case ":path": path = h.value
	case ":authority": if h.value != "" do host = h.value
	}
	stream.method, stream.path, stream.host = strings.clone(method), strings.clone(path), strings.clone(host)
	headers_add(&stream, &stream.request_headers, headers)
	append(&s.streams, stream)
}

@(private = "file")
answer_add :: proc(s: ^Http2_Session, id: u32, headers: []Header) {
	stream := stream_find(s, id)
	if stream == nil do return
	status, _ := http_number(http_header(headers, ":status"))
	// "Early hints" and the like come before the answer and aren't part of it.
	if status >= 100 && status < 200 do return
	if stream.status == 0 do stream.status = status
	// Those after the body, such as grpc-status, belong to the answer as well.
	headers_add(stream, &stream.answer_headers, headers)
}

@(private = "file")
stream_finish :: proc(s: ^Http2_Session, id: u32, at: Moment, to: ^[dynamic]Exchange) {
	for &stream, i in s.streams do if stream.id == id {
		append(to, stream_exchange(s, &stream, at))
		ordered_remove(&s.streams, i)
		return
	}
}

// Takes over what is in the stream.
@(private = "file")
stream_exchange :: proc(s: ^Http2_Session, stream: ^Stream, now: Moment) -> (e: Exchange) {
	is_grpc := false
	for headers in ([2][]Header{stream.request_headers[:], stream.answer_headers[:]}) {
		if strings.contains(strings.to_lower(http_header(headers, "content-type"), context.temp_allocator), "application/grpc") do is_grpc = true
	}
	// gRPC packs each message by itself, and says so in front of it.
	sent := is_grpc ? "" : http_header(stream.request_headers[:], "content-encoding")
	received := is_grpc ? "" : http_header(stream.answer_headers[:], "content-encoding")
	e.id, e.at, e.is_decrypted = flow_id_new(), stream.at, s.is_decrypted
	e.method, e.path, e.host = stream.method, stream.path, stream.host
	e.version = strings.clone(is_grpc ? "HTTP/2 (gRPC)" : "HTTP/2")
	e.request_size, e.answer_size = stream.request_body.total, stream.answer_body.total
	e.request_body = kept_leave(&stream.request_body, sent, s.body_max, s.room)
	e.answer_body = kept_leave(&stream.answer_body, received, s.body_max, s.room)
	e.request_headers, e.answer_headers = headers_leave(&stream.request_headers), headers_leave(&stream.answer_headers)
	e.status = stream.status
	if e.status != 0 {
		e.reason = strings.clone(http_reason(e.status))
		e.took = max(0, now - stream.at)
	}
	return
}

@(private = "file")
headers_leave :: proc(headers: ^[dynamic]Header) -> []Header {
	if len(headers) == 0 {
		delete(headers^)
		return nil
	}
	shrink(headers)
	return headers[:]
}

// HTTP/2 only sends the number.
http_reason :: proc(status: int) -> string {
	switch status {
	case 200: return "OK"
	case 201: return "Created"
	case 204: return "No Content"
	case 301: return "Moved Permanently"
	case 302: return "Found"
	case 304: return "Not Modified"
	case 400: return "Bad Request"
	case 401: return "Unauthorized"
	case 403: return "Forbidden"
	case 404: return "Not Found"
	case 429: return "Too Many Requests"
	case 500: return "Internal Server Error"
	case 502: return "Bad Gateway"
	case 503: return "Service Unavailable"
	}
	return ""
}

// ── One packet by itself ──

// What a packet that opens an HTTP/2 connection says, "" for any other: "HTTP/2 GET /index.html".
http2_summary :: proc(b: []u8) -> string {
	if !strings.has_prefix(string(b), HTTP2_PREFACE) do return ""
	rest, first := b[len(HTTP2_PREFACE):], ""
	for _ in 0 ..< 8 {
		if len(rest) < 9 do break
		length, kind, flags := int(rest[0]) << 16 | int(rest[1]) << 8 | int(rest[2]), rest[3], rest[4]
		payload := rest[9:min(len(rest), 9 + length)]
		if first == "" && kind <= u8(max(Http2_Kind)) do first = http2_kind_name(Http2_Kind(kind))
		if kind == u8(Http2_Kind.Headers) {
			block, _, is_fine := header_block(kind, flags, payload)
			table := hpack_table_make()
			table.entries.allocator = context.temp_allocator
			context.allocator = context.temp_allocator
			headers, ok := hpack_decode(block, &table)
			if !is_fine || !ok do break
			method, path := http_header(headers[:], ":method"), http_header(headers[:], ":path")
			is_grpc := strings.contains(strings.to_lower(http_header(headers[:], "content-type"), context.temp_allocator), "application/grpc")
			return fmt.tprintf("HTTP/2 %s%s %s", is_grpc ? "gRPC " : "", method == "" ? "REQ" : method, path == "" ? "/" : path)
		}
		if 9 + length > len(rest) do break
		rest = rest[9 + length:]
	}
	return first == "" ? "HTTP/2 Connection Preface" : fmt.tprintf("HTTP/2 Preface + %s", first)
}

http2_kind_name :: proc(kind: Http2_Kind) -> string {
	switch kind {
	case .Data: return "DATA"
	case .Headers: return "HEADERS"
	case .Priority: return "PRIORITY"
	case .Reset: return "RST_STREAM"
	case .Settings: return "SETTINGS"
	case .Promise: return "PUSH_PROMISE"
	case .Ping: return "PING"
	case .Go_Away: return "GOAWAY"
	case .Window: return "WINDOW_UPDATE"
	case .Continuation: return "CONTINUATION"
	}
	return ""
}

// ── Writing, for the tests ──

http2_frame_put :: proc(to: ^[dynamic]u8, kind: Http2_Kind, flags: u8, stream: u32, payload: []u8) {
	n := len(payload)
	append(to, u8(n >> 16), u8(n >> 8), u8(n), u8(kind), flags, u8(stream >> 24) & 0x7f, u8(stream >> 16), u8(stream >> 8), u8(stream))
	append(to, ..payload)
}
