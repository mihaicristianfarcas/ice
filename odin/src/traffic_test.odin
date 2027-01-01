package ice

import "base:runtime"
import "core:bytes"
import "core:encoding/hex"
import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"

// What both sides say, in turns.
@(private = "file")
Turn :: struct { is_sent: bool, bytes: []u8 }

@(private = "file")
sent :: proc(text: string) -> Turn { return {true, transmute([]u8)text} }
@(private = "file")
got :: proc(text: string) -> Turn { return {false, transmute([]u8)text} }

@(private = "file")
glue :: proc(parts: ..[]u8) -> []u8 { return bytes.concatenate(parts, context.temp_allocator) }

// One of a few real messages with some of it changed, in memory of its own size, so that the address sanitizer sees a read
// past its end. In the temporary allocator.
damage :: proc(samples: [][]u8) -> []u8 {
	b := slice.clone_to_dynamic(rand.choice(samples), context.temp_allocator)
	for _ in 0 ..< 1 + rand.int_max(5) {
		if len(b) == 0 do break
		at, count := rand.int_max(len(b)), 1 + rand.int_max(8)
		end := min(len(b), at + count)
		switch rand.int_max(9) {
		case 0: b[at] = u8(rand.uint32())
		case 1: b[at] ~= 1 << uint(rand.int_max(8))
		case 2: slice.fill(b[at:end], rand.choice([]u8{0, 0x7f, 0x80, 0xff}))
		case 3: remove_range(&b, at, end)
		case 4: for _ in 0 ..< count do inject_at(&b, at, u8(rand.uint32()))
		case 5: resize(&b, at)
		case 6: inject_at_elems(&b, at, ..slice.clone(b[at:min(len(b), at + 200)], context.temp_allocator))
		case 7:
			other := rand.choice(samples)
			resize(&b, at)
			append(&b, ..other[rand.int_max(len(other) + 1):])
		case: b[at] += rand.float64() < 0.5 ? 1 : 255
		}
	}
	return slice.clone(b[:], context.temp_allocator)
}

noise_seeded :: proc(state: ^rand.Default_Random_State, seed: u64) -> runtime.Random_Generator {
	state^ = rand.create(seed)
	return rand.default_random_generator(state)
}

@(private = "file")
exchanges_free :: proc(list: ^[dynamic]Exchange) {
	for &e in list do wire_free(&e)
	delete(list^)
}

@(private = "file")
read_once :: proc(turns: []Turn, most, limit: int, is_http2: bool, room: ^Body_Room) -> [dynamic]Exchange {
	out: [dynamic]Exchange
	r := traffic_reader_make("example.com", true, limit, room)
	defer traffic_reader_free(r)
	if is_http2 do traffic_reader_expect_http2(r)
	now: Moment = 100
	for turn in turns {
		for rest := turn.bytes; len(rest) > 0; now += 1 {
			n := most == 0 ? len(rest) : min(len(rest), 1 + rand.int_max(most))
			traffic_reader_feed(r, rest[:n], turn.is_sent, now, &out)
			rest = rest[n:]
		}
	}
	traffic_reader_finish(r, now, &out)
	return out
}

@(private = "file")
summary :: proc(list: []Exchange) -> string {
	b := strings.builder_make(context.temp_allocator)
	for e in list {
		fmt.sbprintln(&b, e.method, e.host, e.path, e.version, e.status, e.reason, e.request_size, e.answer_size, len(e.request_headers), len(e.answer_headers), string(e.request_body), string(e.answer_body))
		for f in e.frames do fmt.sbprintln(&b, f.is_outbound, f.kind, f.size, f.preview)
	}
	return strings.to_string(b)
}

// Reads it in one go, and checks that every way of cutting it up gives the same, and that no room stays taken.
@(private = "file")
read :: proc(t: ^testing.T, turns: []Turn, limit := BODY_MAX, is_http2 := false, loc := #caller_location) -> [dynamic]Exchange {
	state: rand.Default_Random_State
	context.random_generator = noise_seeded(&state, 7)
	ROOM :: 8 * 1024 * 1024
	room := Body_Room{ROOM}
	whole := read_once(turns, 0, limit, is_http2, &room)
	said := summary(whole[:])
	is_long: bool
	for turn in turns do if len(turn.bytes) > 500_000 do is_long = true
	for most in (is_long ? []int{5_000, 70_000} : []int{1, 2, 3, 7, 64, 1_000, 5_000}) {
		again := read_once(turns, most, limit, is_http2, &room)
		same := summary(again[:]) == said
		testing.expectf(t, same, "in pieces of up to %d it reads differently", most, loc = loc)
		exchanges_free(&again)
	}
	testing.expect_value(t, room.left, ROOM, loc)
	return whole
}

@(private = "file")
expect_said :: proc(t: ^testing.T, list: []Exchange, wanted: []string, loc := #caller_location) {
	said := make([]string, len(list), context.temp_allocator)
	for e, i in list do said[i] = fmt.tprintf("%s %s %d %s", e.method, e.path, e.status, string(e.answer_body))
	testing.expectf(t, slice.equal(said, wanted), "%q", said, loc = loc)
}

// ── HTTP/1 ──

@(test)
several_requests_on_one_connection_each_get_their_own_answer :: proc(t: ^testing.T) {
	list := read(t, {
		sent("GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"),
		got("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst"),
		sent("POST /two HTTP/1.1\r\nHost: a.example\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"),
		got("HTTP/1.1 100 Continue\r\n\r\n"),
		sent("body"),
		got("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n6;x=y\r\nsecond\r\n1\r\n!\r\n0\r\nTrailer: yes\r\n\r\n"),
		sent("HEAD /three HTTP/1.1\r\nHost: a.example\r\n\r\n"),
		got("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"),
		sent("GET /four HTTP/1.1\r\nHost: a.example\r\n\r\n"),
		got("HTTP/1.1 304 Not Modified\r\nContent-Length: 77\r\n\r\n"),
		sent("PUT /five HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
		got("HTTP/1.1 204 No Content\r\n\r\n"),
	})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET /one 200 first", "POST /two 201 second!", "HEAD /three 200 ", "GET /four 304 ", "PUT /five 204 "})
	if len(list) != 5 do return
	testing.expect_value(t, string(list[1].request_body), "body")
	testing.expect_value(t, string(list[4].request_body), "abc")
	testing.expect(t, list[0].host == "a.example" && list[0].is_decrypted && list[0].reason == "OK" && list[0].took == 1)
	testing.expect(t, list[0].id != 0 && list[0].id != list[1].id)
}

@(test)
requests_that_were_sent_together_are_matched_in_order :: proc(t: ^testing.T) {
	list := read(t, {
		sent("GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\nGET /c HTTP/1.1\r\nHost: x\r\n\r\n"),
		got("HTTP/1.1 200 A\r\nContent-Length: 1\r\n\r\naHTTP/1.1 404 B\r\nContent-Length: 1\r\n\r\nbHTTP/1.1 500 C\r\nContent-Length: 1\r\n\r\nc"),
	})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET /a 200 a", "GET /b 404 b", "GET /c 500 c"})
}

@(test)
a_download_larger_than_what_is_kept_doesnt_hide_what_comes_after_it :: proc(t: ^testing.T) {
	long := strings.repeat("x", 1_000_000, context.temp_allocator)
	list := read(t, {
		sent("GET /film HTTP/1.1\r\nHost: x\r\n\r\n"),
		got(strings.concatenate({"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n", long}, context.temp_allocator)),
		sent("GET /next HTTP/1.1\r\nHost: x\r\n\r\n"),
		got("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"),
	}, 1_000)
	defer exchanges_free(&list)
	if !testing.expect_value(t, len(list), 2) do return
	testing.expect(t, len(list[0].answer_body) == 1_000 && list[0].answer_size == 1_000_000)
	testing.expect_value(t, string(list[1].answer_body), "hi")
}

@(test)
an_answer_without_a_length_ends_with_the_connection :: proc(t: ^testing.T) {
	list := read(t, {sent("GET / HTTP/1.0\r\n\r\n"), got("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\npart one, "), got("part two")})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET / 200 part one, part two"})
	testing.expect_value(t, list[0].host, "example.com")
}

@(test)
a_request_that_never_got_an_answer_is_shown_without_one :: proc(t: ^testing.T) {
	list := read(t, {sent("GET /lost HTTP/1.1\r\nHost: x\r\n\r\nPOST /half HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET /lost 0 ", "POST /half 0 "})
	for e in list do testing.expect(t, e.took == 0)
	testing.expect_value(t, string(list[1].request_body), "abc")
}

@(test)
an_answer_that_comes_before_the_request_was_sent_whole_belongs_to_it :: proc(t: ^testing.T) {
	list := read(t, {
		sent("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\n0123456789"),
		got("HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n"),
		sent("0123456789GET /after HTTP/1.1\r\nHost: x\r\n\r\n"),
		got("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
	})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"POST /upload 413 ", "GET /after 200 "})
}

@(test)
a_chunk_size_that_makes_no_sense_ends_the_reading_and_nothing_else :: proc(t: ^testing.T) {
	for size in ([]string{"-1", "+5", "zz", "", "FFFFFFFFFFFFFFFFFFFF", "7FFFFFFFFFFFFFFF"}) {
		list := read(t, {
			sent("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
			got(fmt.tprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s\r\nabcdef\r\n0\r\n\r\n", size)),
		})
		testing.expectf(t, len(list) == 1 && list[0].status == 200, "%q", size)
		exchanges_free(&list)
	}
}

@(test)
traffic_that_isnt_http_is_left_alone :: proc(t: ^testing.T) {
	list := read(t, {got("SSH-2.0-OpenSSH_9.9\r\n"), sent("SSH-2.0-client\r\n"), {false, slice.clone(make([]u8, 50_000, context.temp_allocator), context.temp_allocator)}})
	testing.expect_value(t, len(list), 0)
	exchanges_free(&list)
	endless := strings.repeat("X-Fill: 0123456789\r\n", 8_000, context.temp_allocator)
	list = read(t, {sent(strings.concatenate({"GET / HTTP/1.1\r\n", endless}, context.temp_allocator))})
	testing.expect(t, len(list) == 0, "a head that never ends isn’t one")
	exchanges_free(&list)
}

@(test)
what_follows_connect_is_for_the_other_end :: proc(t: ^testing.T) {
	list := read(t, {
		sent("CONNECT mail.example:993 HTTP/1.1\r\nHost: mail.example:993\r\n\r\n"),
		got("HTTP/1.1 200 Connection established\r\n\r\n"),
		sent("GET /not-for-us HTTP/1.1\r\n\r\n"),
		got("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
	})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"CONNECT mail.example:993 200 "})
}

@(test)
a_reader_knows_whether_the_server_still_owes_an_answer :: proc(t: ^testing.T) {
	list: [dynamic]Exchange
	defer exchanges_free(&list)
	feed :: proc(r: ^Traffic_Reader, turn: Turn, to: ^[dynamic]Exchange) { traffic_reader_feed(r, turn.bytes, turn.is_sent, 1, to) }
	r := traffic_reader_make("x", true)
	defer traffic_reader_free(r)
	testing.expect(t, !traffic_reader_is_waiting(r))
	feed(r, sent("GET / HTTP/1.1\r\n\r\n"), &list)
	testing.expect(t, traffic_reader_is_waiting(r))
	feed(r, got("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na"), &list)
	testing.expect(t, traffic_reader_is_waiting(r))
	feed(r, got("b"), &list)
	testing.expect(t, !traffic_reader_is_waiting(r))
	feed(r, sent("nonsense"), &list)
	testing.expect(t, traffic_reader_is_waiting(r), "what can’t be read may still wait")
}

// ── Bodies ──

@(test)
bodies_are_only_counted_once_there_is_no_room_for_them :: proc(t: ^testing.T) {
	list: [dynamic]Exchange
	defer exchanges_free(&list)
	ask :: proc(r: ^Traffic_Reader, to: ^[dynamic]Exchange) {
		traffic_reader_feed(r, sent("GET / HTTP/1.1\r\nHost: x\r\n\r\n").bytes, true, 1, to)
		traffic_reader_feed(r, got("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n").bytes, false, 1, to)
		traffic_reader_feed(r, make([]u8, 800, context.temp_allocator), false, 1, to)
	}
	room := Body_Room{1_000}
	first, second := traffic_reader_make("x", true, room = &room), traffic_reader_make("x", true, room = &room)
	ask(first, &list)
	ask(second, &list)
	testing.expect_value(t, room.left, 0)
	traffic_reader_finish(second, 2, &list)
	if testing.expect_value(t, len(list), 1) do testing.expect(t, len(list[0].answer_body) == 200 && list[0].answer_size == 800)
	testing.expect_value(t, room.left, 200)
	traffic_reader_free(second)
	traffic_reader_free(first) // it was never finished
	testing.expect_value(t, room.left, 1_000)
}

// `{"secret":"hello-from-gzip","count":42}`
GZIP_SAMPLE := []u8{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x13, 0xab, 0x56, 0x2a, 0x4e, 0x4d, 0x2e, 0x4a, 0x2d, 0x51, 0xb2, 0x52, 0xca, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x4d, 0x2b, 0xca, 0xcf, 0xd5, 0x4d, 0xaf, 0xca, 0x2c, 0x50, 0xd2, 0x51, 0x4a, 0xce, 0x2f, 0xcd, 0x03, 0xca, 0x98, 0x18, 0xd5, 0x02, 0x00, 0x07, 0x84, 0x77, 0x51, 0x27, 0x00, 0x00, 0x00}

@(test)
packed_bodies_are_opened :: proc(t: ^testing.T) {
	brotli, _ := hex.decode(transmute([]u8)string("1f2500f81da9539fbb702d5686262741d8e8922ded2d888a065e66fc02"), context.temp_allocator)
	pack :: proc(encoding: string, body: []u8) -> Turn {
		return {false, glue(transmute([]u8)fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %d\r\n\r\n", encoding, len(body)), body)}
	}
	ask := sent("GET / HTTP/1.1\r\n\r\n")
	list := read(t, {ask, pack("gzip", GZIP_SAMPLE), ask, pack("br", brotli), ask, pack("gzip", {1, 2, 3}), ask, pack("deflate", GZIP_SAMPLE[10:len(GZIP_SAMPLE) - 8])})
	defer exchanges_free(&list)
	if !testing.expect_value(t, len(list), 4) do return
	testing.expect_value(t, string(list[0].answer_body), `{"secret":"hello-from-gzip","count":42}`)
	testing.expect_value(t, list[0].answer_size, len(GZIP_SAMPLE))
	if brotli_can_open() do testing.expect_value(t, string(list[1].answer_body), "hello brotli hello brotli hello brotli")
	else do testing.expect(t, slice.equal(list[1].answer_body, brotli))
	testing.expect(t, slice.equal(list[2].answer_body, []u8{1, 2, 3}), "what can’t be opened stays as it came")
	testing.expect_value(t, string(list[3].answer_body), `{"secret":"hello-from-gzip","count":42}`)
}

@(test)
a_packed_body_that_was_cut_off_still_gives_its_beginning :: proc(t: ^testing.T) {
	whole := `{"secret":"hello-from-gzip","count":42}`
	for n in 0 ..< len(GZIP_SAMPLE) {
		out, _ := unpack(GZIP_SAMPLE[:n], "gzip")
		testing.expectf(t, strings.has_prefix(whole, string(out)), "%d: %q", n, string(out))
		if n == len(GZIP_SAMPLE) - 12 do testing.expect(t, len(out) > 20)
		delete(out)
	}
	wrapped := glue({0x78, 0x9c}, GZIP_SAMPLE[10:len(GZIP_SAMPLE) - 8], {0, 0, 0, 0})
	out, ok := unpack(wrapped, "deflate")
	testing.expect(t, ok && string(out) == whole, "some servers put two more bytes in front")
	delete(out)
}

@(test)
a_small_body_cant_become_a_huge_one :: proc(t: ^testing.T) {
	// Two bytes that stand for 258 zeros each, after a first one: fixed codes, so that the whole thing is written by hand.
	bits := make([dynamic]u8, context.temp_allocator)
	used: uint
	put :: proc(to: ^[dynamic]u8, used: ^uint, value, count: uint) {
		for i in 0 ..< count {
			if used^ % 8 == 0 do append(to, 0)
			to[len(to) - 1] |= u8(value >> i & 1) << (used^ % 8)
			used^ += 1
		}
	}
	put(&bits, &used, 0b011, 3) // the last block, fixed codes
	put(&bits, &used, 0b00001100, 8) // a zero
	for _ in 0 ..< 200_000 {
		put(&bits, &used, 0b10100011, 8) // 258 bytes
		put(&bits, &used, 0, 5) // from one byte back
	}
	put(&bits, &used, 0, 7)
	begun := time.tick_now()
	out, _ := unpack(bits[:], "deflate")
	testing.expect(t, len(out) > 0 && len(out) <= UNPACK_MAX)
	testing.expect(t, time.tick_since(begun) < 5 * time.Second)
	delete(out)
}

// ── WebSocket ──

@(private = "file")
ws_frame :: proc(first: u8, payload: string, mask: []u8 = nil) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, first)
	marked: u8 = mask == nil ? 0 : 0x80
	n := len(payload)
	switch {
	case n < 126: append(&b, marked | u8(n))
	case n < 65_536: append(&b, marked | 126, u8(n >> 8), u8(n))
	case:
		append(&b, marked | 127)
		for i in 0 ..< 8 do append(&b, u8(u64(n) >> uint(56 - 8 * i)))
	}
	append(&b, ..mask)
	for c, i in transmute([]u8)payload do append(&b, mask == nil ? c : c ~ mask[i & 3])
	return b[:]
}

@(private = "file")
UPGRADE := "GET /live HTTP/1.1\r\nHost: chat.example\r\nUpgrade: websocket\r\n\r\n"
@(private = "file")
UPGRADED := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
@(private = "file")
UPGRADED_PACKED := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"

@(test)
websocket_messages_of_any_length_are_read :: proc(t: ^testing.T) {
	long := strings.repeat("a", 100_000, context.temp_allocator)
	list := read(t, {
		sent(UPGRADE), got(UPGRADED),
		{true, ws_frame(0x81, `{"hello":"there"}`, {1, 2, 3, 4})},
		{false, glue(ws_frame(0x82, long), ws_frame(0x89, ""), ws_frame(0x81, "after"))},
		{true, glue(ws_frame(0x81, long, {9, 8, 7, 6}), ws_frame(0x88, "\x03\xe8", {0, 0, 0, 1}))},
	})
	defer exchanges_free(&list)
	if !testing.expect_value(t, len(list), 7) do return
	kinds := [?]string{"text", "binary", "ping", "text", "text", "close"}
	sizes := [?]int{17, 100_000, 0, 5, 100_000, 2}
	for e, i in list[1:] {
		testing.expect(t, e.method == "WS" && len(e.frames) == 1)
		testing.expect_value(t, e.frames[0].kind, kinds[i])
		testing.expect_value(t, e.frames[0].size, sizes[i])
	}
	testing.expect_value(t, list[1].frames[0].preview, `{"hello":"there"}`)
	testing.expect(t, list[1].frames[0].is_outbound && !list[4].frames[0].is_outbound)
	testing.expect_value(t, list[4].frames[0].preview, "after")
	testing.expect_value(t, len(list[5].frames[0].preview), WS_SHOWN_MAX)
	testing.expect_value(t, list[1].path, "frame (text)")
}

@(test)
packed_websocket_messages_can_be_read_also_when_they_point_at_earlier_ones :: proc(t: ^testing.T) {
	mask := []u8{5, 6, 7, 8}
	// The first two are the standard's own example.
	list := read(t, {
		sent(UPGRADE), got(UPGRADED_PACKED),
		{false, ws_frame(0xc1, "\xf2\x48\xcd\xc9\xc9\x07\x00")},
		{false, ws_frame(0x81, "plain")},
		{false, ws_frame(0xc1, "\xf2\x00\x11\x00\x00")},
		{true, glue(ws_frame(0x41, "\xf2\x48\xcd", mask), ws_frame(0x89, "!", mask), ws_frame(0x80, "\xc9\xc9\x07\x00", mask))},
	})
	defer exchanges_free(&list)
	if !testing.expect_value(t, len(list), 7) do return
	for wanted, i in ([]string{"Hello", "plain", "Hello"}) {
		testing.expect_value(t, list[1 + i].frames[0].preview, wanted)
		testing.expect_value(t, list[1 + i].frames[0].size, 5)
	}
	testing.expect_value(t, list[5].frames[0].kind, "ping")
	testing.expect_value(t, list[4].frames[0].size + list[6].frames[0].size, 5)
}

@(test)
a_packed_message_that_cant_be_opened_is_shown_as_bytes :: proc(t: ^testing.T) {
	list := read(t, {sent(UPGRADE), got(UPGRADED_PACKED), {false, ws_frame(0xc1, strings.repeat("\xff", 40, context.temp_allocator))}})
	defer exchanges_free(&list)
	if !testing.expect_value(t, len(list), 2) do return
	testing.expect(t, strings.contains(list[1].frames[0].preview, "ff") && !strings.contains(list[1].frames[0].preview, "\ufffd"))
}

// ── HTTP/2 ──

@(private = "file")
h2 :: proc(kind: Http2_Kind, flags: u8, stream: u32, payload: []u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	http2_frame_put(&b, kind, flags, stream, payload)
	return b[:]
}

@(private = "file")
h2_block :: proc(list: ..Header) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	hpack_encode(&b, list)
	return b[:]
}

@(private = "file")
h2_headers :: proc(stream: u32, is_end: bool, list: ..Header) -> []u8 { return h2(.Headers, is_end ? 5 : 4, stream, h2_block(..list)) }

@(private = "file")
h2_ask :: proc(path: string, stream: u32) -> []u8 { return h2_headers(stream, true, {":method", "GET"}, {":path", path}, {":authority", "h2.example"}) }

@(private = "file")
PREFACE := HTTP2_PREFACE

@(test)
http2_is_recognised_by_its_greeting :: proc(t: ^testing.T) {
	list := read(t, {
		{true, glue(transmute([]u8)PREFACE, h2(.Settings, 0, 0, nil), h2_ask("/a", 1))},
		{false, glue(h2_headers(1, false, {":status", "200"}), h2(.Data, 1, 1, {'y', 'e', 's'}))},
	})
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET /a 200 yes"})
	testing.expect_value(t, list[0].host, "h2.example")
}

@(test)
http2_padding_early_hints_split_headers_and_headers_after_the_body :: proc(t: ^testing.T) {
	block := h2_block({":status", "200"}, {"x-long", strings.repeat("v", 300, context.temp_allocator)})
	padding := make([]u8, 200, context.temp_allocator)
	list := read(t, {
		{true, glue(transmute([]u8)PREFACE, h2_ask("/a", 1))},
		{false, glue(
			h2_headers(1, false, {":status", "103"}, {"link", "</a.css>"}),
			h2(.Headers, 8, 1, glue({4}, block[:100], padding[:4])),
			h2(.Continuation, 4, 1, block[100:]),
			h2(.Data, 8, 1, glue({200}, {'b', 'o', 'd', 'y'}, padding)),
			h2_headers(1, true, {"grpc-status", "0"}),
		)},
		// Headers for a stream that has ended don't begin a new one.
		{true, h2_headers(1, false, {"late", "yes"})},
	}, is_http2 = true)
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET /a 200 body"})
	h := list[0].answer_headers
	testing.expect(t, len(h) == 2 && h[0].name == "x-long" && h[1].name == "grpc-status")
}

@(test)
a_frame_of_several_megabytes_isnt_put_together_first :: proc(t: ^testing.T) {
	list := read(t, {
		{true, glue(transmute([]u8)PREFACE, h2_ask("/film", 1), h2_ask("/next", 3))},
		{false, glue(h2_headers(1, false, {":status", "200"}), h2(.Data, 1, 1, make([]u8, 2_000_000, context.temp_allocator)))},
		{false, h2_headers(3, true, {":status", "404"})},
	}, 2_000, true)
	defer exchanges_free(&list)
	if !testing.expect_value(t, len(list), 2) do return
	testing.expect(t, list[0].path == "/film" && len(list[0].answer_body) == 2_000 && list[0].answer_size == 2_000_000)
	testing.expect(t, list[1].path == "/next" && list[1].status == 404)
}

@(test)
what_the_server_sends_unasked_is_shown_with_the_request_it_stands_for :: proc(t: ^testing.T) {
	promise := h2(.Promise, 4, 1, glue({0, 0, 0, 2}, h2_block({":method", "GET"}, {":path", "/pushed.css"}, {":authority", "h2.example"})))
	list := read(t, {
		{true, glue(transmute([]u8)PREFACE, h2_ask("/", 1))},
		{false, glue(promise, h2_headers(1, true, {":status", "200"}), h2_headers(2, true, {":status", "200"}))},
	}, is_http2 = true)
	defer exchanges_free(&list)
	expect_said(t, list[:], {"GET / 200 ", "GET /pushed.css 200 "})
}

@(test)
the_header_table_holds_as_many_bytes_as_the_standard_says_not_as_many_entries :: proc(t: ^testing.T) {
	table := hpack_table_make()
	defer hpack_table_free(&table)
	add :: proc(t: ^testing.T, table: ^Hpack_Table, name, value: string) {
		b := make([dynamic]u8, context.temp_allocator)
		append(&b, 0x40)
		hpack_encode_text(&b, name)
		hpack_encode_text(&b, value)
		_, ok := hpack_decode(b[:], table)
		testing.expect(t, ok)
	}
	for i in 100 ..< 300 do add(t, &table, fmt.tprintf("k%d", i), "v")
	testing.expect_value(t, hpack_count(&table), 4_096 / 37)
	limit := make([dynamic]u8, context.temp_allocator)
	hpack_encode_number(&limit, 65_536, 5, 0x20)
	_, ok := hpack_decode(limit[:], &table)
	testing.expect(t, ok)
	for i in 1_000 ..< 2_000 do add(t, &table, fmt.tprintf("k%d", i), "v")
	testing.expect(t, hpack_count(&table) > 1_000)
	oldest := make([dynamic]u8, context.temp_allocator)
	hpack_encode_number(&oldest, 61 + 1_000, 7, 0x80)
	found, _ := hpack_decode(oldest[:], &table)
	testing.expect(t, len(found) == 1 && found[0].name == "k1000")
	// One that is larger than the table empties it.
	hpack_decode({0x3f, 0xe1, 0x1f}, &table)
	add(t, &table, "big", strings.repeat("x", 5_000, context.temp_allocator))
	testing.expect_value(t, hpack_count(&table), 0)
}

@(test)
a_few_bytes_cant_stand_for_gigabytes_of_headers :: proc(t: ^testing.T) {
	table := hpack_table_make()
	defer hpack_table_free(&table)
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x40)
	hpack_encode_text(&b, "bomb")
	hpack_encode_text(&b, strings.repeat("x", 4_000, context.temp_allocator))
	for _ in 0 ..< 200_000 do append(&b, 0x80 | 62)
	list, ok := hpack_decode(b[:], &table)
	testing.expect(t, ok)
	size: int
	for h in list do size += len(h.name) + len(h.value)
	testing.expect(t, size > 4_000 && size <= HPACK_LIST_MAX)
}

@(test)
headers_can_be_written_with_the_short_letters_of_the_standard :: proc(t: ^testing.T) {
	// RFC 7541, C.4.1: www.example.com in Huffman code.
	table := hpack_table_make()
	defer hpack_table_free(&table)
	list, ok := hpack_decode({0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff}, &table)
	testing.expect(t, ok && len(list) == 4)
	testing.expect(t, list[0] == {":method", "GET"} && list[1] == {":scheme", "http"} && list[2] == {":path", "/"} && list[3] == {":authority", "www.example.com"})
}

// ── Noise ──

@(test)
damaged_traffic_never_breaks_a_reader_and_never_keeps_room :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise_seeded(&state, 99)
	room := Body_Room{1_000_000}
	for round in 0 ..< NOISE_ROUNDS / 2 {
		turns: []Turn
		switch round % 4 {
		case 0: turns = {
			sent("POST /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nGET /b HTTP/1.1\r\nHost: b\r\n\r\n"),
			got("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Encoding: gzip\r\n\r\nabcHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
		}
		case 1: turns = {
			{true, glue(transmute([]u8)PREFACE, h2_ask("/a", 1), h2_ask("/b", 3))},
			{false, glue(h2_headers(1, false, {":status", "200"}, {"content-encoding", "br"}), h2(.Data, 9, 1, {2, 1, 2, 3, 0, 0}))},
			{false, {0, 0, 6, 1, 4, 0, 0, 0, 3, 0x40, 1, 0x61, 1, 0x62, 0xbe}},
		}
		case 2: turns = {
			sent(UPGRADE), got(UPGRADED_PACKED),
			{false, glue(ws_frame(0xc1, "\xf2\x48\xcd\xc9\xc9\x07\x00"), ws_frame(0x82, strings.repeat("\x00", 300, context.temp_allocator)))},
			{true, ws_frame(0x81, "abc", {1, 2, 3, 4})},
		}
		case 3: turns = {
			sent("GET / HTTP/1.1\r\n\r\n"),
			{false, glue(transmute([]u8)fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(GZIP_SAMPLE)), GZIP_SAMPLE)},
		}
		}
		for _ in 0 ..< 1 + rand.int_max(3) {
			turn := &turns[rand.int_max(len(turns))]
			turn.bytes = damage({turn.bytes})
		}
		list := read_once(turns, round % 8 < 4 ? 0 : 40, 10_000, false, &room)
		exchanges_free(&list)
		for turn in turns {
			http2_summary(turn.bytes)
			http_opening_parse(turn.bytes)
			http_message_parse(turn.bytes, turn.is_sent)
		}
		free_all(context.temp_allocator)
	}
	testing.expect_value(t, room.left, 1_000_000)
}
