package ice

import "base:runtime"
import "core:bytes"
import "core:strings"

// Reads what the two sides of a connection say to each other, as it passes: requests and answers over HTTP/1.1 and HTTP/2, and
// the messages of a WebSocket.
//
// Every byte is looked at once. Only the start of a body is kept, however long it is, and what comes after it is still
// understood. When the two sides speak something else, it stops looking and keeps nothing.

REQUESTS_WAITING_MAX :: 64 // nobody asks for this many things without waiting for an answer

@(private = "file")
Language :: enum u8 { Http, Http2, Web_Socket, Unknown }

@(private = "file")
Stage :: enum u8 {
	Head,
	Body, // as many bytes as the headers said
	Chunk_Size, Chunk, Chunk_End,
	Trailers, // headers after the last chunk, up to an empty line
	Until_Closed, // an answer that ends when the connection does
}

@(private = "file")
Message :: struct {
	head: Http_Head,
	at:   Moment,
	body: Kept_Body,
}

// One WebSocket frame, as far as it is here.
@(private = "file")
Frame :: struct {
	header:               [14]u8,
	header_count:         int,
	left, size, position: int,
	mask:                 [4]u8,
	shown:                [dynamic]u8,
	is_reading:           bool,
	is_packed:            bool,
	message_is_packed:    bool, // what the message began as. Its later frames don't repeat it
	inflater:             Inflater,
}

// One direction.
@(private = "file")
Side :: struct {
	stage:       Stage,
	left:        int,
	line:        [dynamic]u8, // a head or a line that isn't complete
	message:     Message,
	has_message: bool,
	frame:       Frame,
	is_ignored:  bool,
}

// For one thread at a time.
Traffic_Reader :: struct {
	allocator:    runtime.Allocator,
	host:         string,
	is_decrypted: bool,
	body_max:     int,
	room:         ^Body_Room,
	language:     Language,
	sides:        [2]Side, // sent, received
	asked:        [dynamic]Message, // requests that were sent whole and wait for their answer, oldest first
	packs_frames: bool, // the WebSocket's messages are compressed
	http2:        ^Http2_Session,
}

traffic_reader_make :: proc(host: string, is_decrypted: bool, body_max := BODY_MAX, room: ^Body_Room = nil) -> ^Traffic_Reader {
	r := new(Traffic_Reader)
	r.allocator, r.host, r.is_decrypted, r.body_max = context.allocator, strings.clone(host), is_decrypted, body_max
	r.room = room == nil ? &body_room : room
	return r
}

traffic_reader_free :: proc(r: ^Traffic_Reader) {
	if r == nil do return
	context.allocator = r.allocator
	reader_forget(r)
	delete(r.asked)
	delete(r.host)
	free(r)
}

// The two sides agreed on HTTP/2 before the first byte.
traffic_reader_expect_http2 :: proc(r: ^Traffic_Reader) {
	if r.language != .Http do return
	context.allocator = r.allocator
	r.language, r.http2 = .Http2, http2_make(r.host, r.is_decrypted, r.body_max, r.room)
}

// Whether the server still has something to say to the app. Also true when Ice can't tell.
traffic_reader_is_waiting :: proc(r: ^Traffic_Reader) -> bool {
	switch r.language {
	case .Http: return len(r.asked) > 0 || r.sides[0].has_message || r.sides[1].has_message || r.sides[0].is_ignored || r.sides[1].is_ignored
	case .Http2: return r.http2.is_lost || len(r.http2.streams) > 0
	case .Web_Socket: return false // both sides say goodbye before one of them closes it
	case .Unknown:
	}
	return true
}

// Appends every exchange that these bytes completed: once each, when its answer has ended. Each message of a WebSocket is one
// of its own, with the method "WS". They belong to the caller (`wire_free`), from the allocator the reader was made with.
traffic_reader_feed :: proc(r: ^Traffic_Reader, bytes: []u8, is_sent: bool, at: Moment, to: ^[dynamic]Exchange) {
	context.allocator = r.allocator
	side := &r.sides[is_sent ? 0 : 1]
	rest := bytes
	for len(rest) > 0 {
		switch r.language {
		case .Http:
			if side.is_ignored do return
			if is_sent do read_sent(r, &rest, at)
			else do read_received(r, &rest, at, to)
		case .Web_Socket: if !read_frame(r, &rest, &side.frame, is_sent, at, to) do reader_forget(r)
		case .Http2: http2_feed(r.http2, rest, is_sent, at, to); return
		case .Unknown: return
		}
	}
	// Nothing that is still open will get an answer Ice can read.
	if r.language == .Http && r.sides[1].is_ignored do give_up_waiting(r, at, to)
}

// The connection has closed. Appends what was asked and never answered to the end, as far as it got.
traffic_reader_finish :: proc(r: ^Traffic_Reader, at: Moment, to: ^[dynamic]Exchange) {
	context.allocator = r.allocator
	#partial switch r.language {
	case .Http2: http2_finish(r.http2, at, to)
	case .Http:
		give_up_waiting(r, at, to)
		if request, ok := take_message(&r.sides[0]); ok do append(to, exchange_make(r, &request, nil, at))
	}
	reader_forget(r)
}

@(private = "file")
give_up_waiting :: proc(r: ^Traffic_Reader, at: Moment, to: ^[dynamic]Exchange) {
	if answer, ok := take_message(&r.sides[1]); ok {
		request, is_known := take_request(r)
		append(to, exchange_make(r, is_known ? &request : nil, &answer, at))
	}
	for &request in r.asked do append(to, exchange_make(r, &request, nil, at))
	clear(&r.asked)
}

@(private = "file")
take_message :: proc(side: ^Side) -> (m: Message, ok: bool) {
	m, ok = side.message, side.has_message
	side.message, side.has_message = {}, false
	return
}

// The one the next answer is for. It can still be on its way, when the server has seen enough of it: then the answer goes with
// what was sent until now, and the rest of the request is read and not kept.
@(private = "file")
take_request :: proc(r: ^Traffic_Reader) -> (m: Message, ok: bool) {
	if len(r.asked) == 0 do return take_message(&r.sides[0])
	m = r.asked[0]
	ordered_remove(&r.asked, 0)
	return m, true
}

@(private = "file")
message_free :: proc(r: ^Traffic_Reader, m: ^Message) {
	wire_free(&m.head)
	delete(kept_leave(&m.body, "", 0, r.room))
}

@(private = "file")
sides_clear :: proc(r: ^Traffic_Reader) {
	for &side in r.sides {
		if side.has_message do message_free(r, &side.message)
		delete(side.line)
		delete(side.frame.shown)
		inflater_free(&side.frame.inflater, r.room)
		side = {}
	}
}

@(private = "file")
reader_forget :: proc(r: ^Traffic_Reader) {
	sides_clear(r)
	for &m in r.asked do message_free(r, &m)
	clear(&r.asked)
	if r.http2 != nil do http2_free(r.http2)
	r.http2, r.language = nil, .Unknown
}

// ── HTTP/1 ──

@(private = "file")
read_sent :: proc(r: ^Traffic_Reader, rest: ^[]u8, at: Moment) {
	side := &r.sides[0]
	if side.stage == .Head {
		head, ok := read_head(rest, side, true)
		if !ok do return
		if head.first[0] == "PRI" {
			// The greeting of HTTP/2, on a connection where nobody announced it.
			wire_free(&head)
			traffic_reader_expect_http2(r)
			PREFACE := HTTP2_PREFACE
			http2_feed(r.http2, transmute([]u8)PREFACE[:18], true, at, nil)
			return
		}
		if len(r.asked) >= REQUESTS_WAITING_MAX {
			wire_free(&head)
			reader_forget(r)
			return
		}
		side.message, side.has_message = {head = head, at = at}, true
		side_expect(side, head, .Body)
	}
	if !read_body(rest, side, r.body_max, r.room) do return
	if request, ok := take_message(side); ok do append(&r.asked, request)
}

@(private = "file")
read_received :: proc(r: ^Traffic_Reader, rest: ^[]u8, at: Moment, to: ^[dynamic]Exchange) {
	side := &r.sides[1]
	if side.stage == .Head {
		head, ok := read_head(rest, side, false)
		if !ok do return
		status, _ := http_number(head.first[1])
		if status != 101 && status >= 100 && status < 200 {
			wire_free(&head) // "go on", or "early hints". The answer comes after it
			return
		}
		method := len(r.asked) > 0 ? r.asked[0].head.first[0] : r.sides[0].message.head.first[0]
		side.message, side.has_message = {head = head, at = at}, true
		side_expect(side, head, .Until_Closed)
		is_empty := status == 101 || status == 204 || status == 304 || method == "HEAD" || method == "CONNECT" && status / 100 == 2
		if is_empty do side.stage, side.left = .Body, 0
	}
	if !read_body(rest, side, r.body_max, r.room) do return
	answer := take_message(side) or_else {}
	request, is_known := take_request(r)
	status, _ := http_number(answer.head.first[1])
	is_tunnel := is_known && request.head.first[0] == "CONNECT" && status / 100 == 2
	upgrade: string
	if status == 101 {
		upgrade = strings.to_lower(http_header(answer.head.headers, "upgrade"), context.temp_allocator)
		if upgrade == "" do upgrade = "websocket"
		extensions := strings.to_lower(http_header(answer.head.headers, "sec-websocket-extensions"), context.temp_allocator)
		r.packs_frames = strings.contains(extensions, "permessage-deflate")
	}
	append(to, exchange_make(r, is_known ? &request : nil, &answer, at))

	switch {
	case is_tunnel: reader_forget(r) // what follows is for somebody else
	case strings.contains(upgrade, "websocket"):
		sides_clear(r)
		r.language = .Web_Socket
	case strings.contains(upgrade, "h2c"):
		sides_clear(r)
		traffic_reader_expect_http2(r)
	case upgrade != "": reader_forget(r)
	}
}

// Not ok until the head is complete. Something that isn't one ends the reading of this side.
@(private = "file")
read_head :: proc(rest: ^[]u8, side: ^Side, is_request: bool) -> (head: Http_Head, ok: bool) {
	END := [4]u8{'\r', '\n', '\r', '\n'}
	// Some send an empty line between messages.
	if len(side.line) == 0 do for len(rest) > 0 && (rest[0] == '\r' || rest[0] == '\n') do rest^ = rest[1:]
	if len(rest) == 0 do return
	known := len(side.line)
	taken := rest[:min(len(rest), HTTP_HEAD_MAX - known)]
	whole := taken
	if known > 0 {
		append(&side.line, ..taken)
		whole = side.line[:]
	}
	if !can_begin(whole, is_request) {
		side_ignore(side)
		return
	}
	from := max(0, known - 3)
	end := bytes.index(whole[from:], END[:])
	if end < 0 {
		if known == 0 do append(&side.line, ..taken)
		rest^ = rest[len(taken):]
		if len(side.line) >= HTTP_HEAD_MAX do side_ignore(side)
		return
	}
	length := from + end + 4
	head, ok = http_head_parse(whole[:length - 4], length)
	rest^ = rest[length - known:]
	line_clear(side)
	if ok && !is_request do if _, is_status := http_number(head.first[1]); !is_status {
		wire_free(&head)
		ok = false
	}
	if !ok do side_ignore(side)
	return
}

// Whether this can still become a request or an answer.
@(private = "file")
can_begin :: proc(line: []u8, is_request: bool) -> bool {
	fits :: proc(line: []u8, start: string) -> bool {
		n := min(len(line), len(start))
		return string(line[:n]) == start[:n]
	}
	if !is_request do return fits(line, "HTTP/")
	for m in HTTP_METHODS do if fits(line, m) do return true
	return fits(line, HTTP2_PREFACE[:18])
}

@(private = "file")
line_clear :: proc(side: ^Side) {
	clear(&side.line)
	if cap(side.line) > HTTP_LINE_MAX {
		delete(side.line)
		side.line = {}
	}
}

@(private = "file")
side_ignore :: proc(side: ^Side) {
	line_clear(side)
	side.is_ignored = true
}

// What comes after the head. `unsaid`: when it doesn't say.
@(private = "file")
side_expect :: proc(side: ^Side, head: Http_Head, unsaid: Stage) {
	side.stage, side.left = unsaid, 0
	coding := strings.to_lower(http_header(head.headers, "transfer-encoding"), context.temp_allocator)
	if strings.contains(coding, "chunked") { side.stage = .Chunk_Size; return }
	if length, ok := http_number(strings.trim_space(http_header(head.headers, "content-length"))); ok do side.stage, side.left = .Body, length
}

// True once the message is complete.
@(private = "file")
read_body :: proc(rest: ^[]u8, side: ^Side, limit: int, room: ^Body_Room) -> bool {
	keep :: proc(rest: ^[]u8, side: ^Side, count, limit: int, room: ^Body_Room) -> int {
		part := rest[:min(len(rest), count)]
		if side.has_message do kept_add(&side.message.body, part, limit, room)
		rest^ = rest[len(part):]
		return len(part)
	}
	for !side.is_ignored {
		switch side.stage {
		case .Head: return true
		case .Body:
			side.left -= keep(rest, side, side.left, limit, room)
			if side.left > 0 do return false
			side.stage = .Head
		case .Until_Closed:
			keep(rest, side, len(rest), limit, room)
			return false
		case .Chunk:
			side.left -= keep(rest, side, side.left, limit, room)
			if side.left > 0 do return false
			side.stage = .Chunk_End
		case .Chunk_End:
			line := read_line(rest, side) or_return
			if line != "" do side_ignore(side)
			side.stage = .Chunk_Size
		case .Chunk_Size:
			line := read_line(rest, side) or_return
			if at := strings.index_byte(line, ';'); at >= 0 do line = line[:at]
			size, ok := http_number(strings.trim_space(line), 16)
			if !ok do side_ignore(side)
			side.stage, side.left = size == 0 ? .Trailers : .Chunk, size
		case .Trailers:
			line := read_line(rest, side) or_return
			if line == "" do side.stage = .Head
		}
	}
	return false
}

// Not ok until the line is complete. It lives until the end of the call from the outside.
@(private = "file")
read_line :: proc(rest: ^[]u8, side: ^Side) -> (line: string, ok: bool) {
	end := bytes.index_byte(rest^, '\n')
	part := rest[:end < 0 ? len(rest) : end]
	if len(side.line) + len(part) > HTTP_LINE_MAX {
		side_ignore(side)
		return
	}
	rest^ = rest[end < 0 ? len(rest) : end + 1:]
	if end < 0 {
		append(&side.line, ..part)
		return
	}
	line = string(part)
	if len(side.line) > 0 {
		append(&side.line, ..part)
		line = strings.clone(string(side.line[:]), context.temp_allocator)
		clear(&side.line)
	}
	return strings.trim_suffix(line, "\r"), true
}

// Takes over both. Either can be missing.
@(private = "file")
exchange_make :: proc(r: ^Traffic_Reader, request, answer: ^Message, now: Moment) -> (e: Exchange) {
	e.id, e.is_decrypted = flow_id_new(), r.is_decrypted
	e.at = request != nil ? request.at : answer != nil ? answer.at : now
	if request != nil {
		first := request.head.first
		e.method, e.path, e.version, e.request_headers = first[0], first[1], first[2], request.head.headers
		e.request_size = request.body.total
		e.request_body = kept_leave(&request.body, http_header(e.request_headers, "content-encoding"), r.body_max, r.room)
	} else {
		e.method, e.path = strings.clone("RESPONSE"), strings.clone("/")
	}
	host := http_header(e.request_headers, "host")
	e.host = strings.clone(host == "" ? r.host : host)
	if answer != nil {
		first := answer.head.first
		e.status, _ = http_number(first[1])
		e.reason, e.answer_headers = first[2], answer.head.headers
		e.answer_size = answer.body.total
		e.answer_body = kept_leave(&answer.body, http_header(e.answer_headers, "content-encoding"), r.body_max, r.room)
		e.took = max(0, now - e.at)
		if e.version == "" do e.version = first[0]
		else do delete(first[0])
		delete(first[1])
	}
	if e.version == "" do e.version = strings.clone("HTTP/1.1")
	return
}

// One whole message at the start of `b`, in the temporary allocator. Not ok when its end isn't there.
http_message_parse :: proc(b: []u8, is_request: bool, body_max := BODY_MAX) -> (head: Http_Head, body: []u8, length: int, ok: bool) {
	context.allocator = context.temp_allocator
	room := Body_Room{max(int)}
	side: Side
	rest := b
	side.message.head = read_head(&rest, &side, is_request) or_return
	head, side.has_message = side.message.head, true
	status, _ := http_number(head.first[1])
	side_expect(&side, head, is_request ? .Body : .Until_Closed)
	if !is_request && (status / 100 == 1 || status == 204 || status == 304) do side.stage, side.left = .Body, 0
	is_open := side.stage == .Until_Closed
	if !read_body(&rest, &side, body_max, &room) && !is_open do return
	body = kept_leave(&side.message.body, http_header(head.headers, "content-encoding"), body_max, &room)
	return head, body, len(b) - len(rest), true
}

// ── WebSocket (RFC 6455) ──

// False for something that isn't a frame.
@(private = "file")
read_frame :: proc(r: ^Traffic_Reader, rest: ^[]u8, f: ^Frame, is_sent: bool, at: Moment, to: ^[dynamic]Exchange) -> bool {
	if !f.is_reading {
		for f.header_count < frame_header_length(f) {
			if len(rest) == 0 do return true
			f.header[f.header_count] = rest[0]
			f.header_count += 1
			rest^ = rest[1:]
		}
		if !frame_begin(r, f) do return false
	}
	part := rest[:min(len(rest), f.left)]
	frame_add(r, f, part)
	rest^ = rest[len(part):]
	f.left -= len(part)
	f.position += len(part)
	if f.left > 0 do return true

	opcode, is_last := f.header[0] & 15, f.header[0] & 0x80 != 0
	shown, size := f.shown[:], f.size
	is_readable := opcode > 2 || !f.message_is_packed
	fresh: []u8
	defer delete(fresh)
	if f.is_packed {
		is_open: bool
		// What can't be opened is shown as the bytes it came as.
		if fresh, is_open = inflater_open(&f.inflater, is_last, r.room); is_open {
			shown, size, is_readable = fresh[:min(len(fresh), WS_SHOWN_MAX)], len(fresh), true
		}
	}
	frame := ws_frame_describe(opcode, shown, size, is_sent, is_readable, at)
	e := Exchange{id = flow_id_new(), at = at, method = strings.clone("WS"), host = strings.clone(r.host), is_decrypted = r.is_decrypted}
	e.path = strings.concatenate({"frame (", frame.kind, ")"})
	e.version = strings.clone("HTTP/1.1")
	e.frames = make([]Web_Frame, 1)
	e.frames[0] = frame
	append(to, e)
	f.is_reading, f.header_count = false, 0
	clear(&f.shown)
	return true
}

// Two bytes say how many there are.
@(private = "file")
frame_header_length :: proc(f: ^Frame) -> int {
	if f.header_count < 2 do return 2
	short := f.header[1] & 0x7f
	return (short == 126 ? 4 : short == 127 ? 10 : 2) + (f.header[1] & 0x80 != 0 ? 4 : 0)
}

@(private = "file")
frame_begin :: proc(r: ^Traffic_Reader, f: ^Frame) -> bool {
	short := int(f.header[1] & 0x7f)
	end := short == 126 ? 4 : short == 127 ? 10 : 2
	size := u64(short)
	if short >= 126 {
		size = 0
		for b in f.header[2:end] do size = size << 8 | u64(b)
	}
	if size > u64(max(int)) do return false
	f.size, f.left, f.position, f.mask = int(size), int(size), 0, {}
	if f.header[1] & 0x80 != 0 do copy(f.mask[:], f.header[end:end + 4])
	f.is_reading = true
	// Only the first frame of a message says that it's compressed. Pings and the like never are.
	opcode := f.header[0] & 15
	if opcode == 1 || opcode == 2 do f.message_is_packed = r.packs_frames && f.header[0] & 0x40 != 0
	f.is_packed = opcode <= 2 && f.message_is_packed && !f.inflater.has_failed
	return true
}

@(private = "file")
frame_add :: proc(r: ^Traffic_Reader, f: ^Frame, part: []u8) {
	piece: [4 * 1024]u8 = ---
	position := f.position
	for rest := part; len(rest) > 0; {
		is_wanted := f.is_packed && !f.inflater.has_failed
		if !is_wanted && len(f.shown) >= WS_SHOWN_MAX do return
		n := copy(piece[:], rest)
		for &b, i in piece[:n] do b ~= f.mask[(position + i) & 3]
		append(&f.shown, ..piece[:min(n, WS_SHOWN_MAX - len(f.shown))])
		if is_wanted do inflater_add(&f.inflater, piece[:n], r.room)
		rest = rest[n:]
		position += n
	}
}
