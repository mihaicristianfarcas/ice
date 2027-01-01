package ice

import "core:compress"
import "core:compress/deflate"
import "core:strings"

// Opens what was packed on the way. How much comes out is only known afterwards, and a few bytes can stand for gigabytes,
// so everything here has a limit. What was cut off still gives its beginning.

UNPACK_MAX :: 2 * 1024 * 1024
WINDOW_MAX :: 32 * 1024 // how far back a packed message can point
WS_PACKED_MAX :: 1024 * 1024
WS_OPENED_MAX :: 8 * 1024 * 1024
WS_PARTS_MAX :: 16 // streams that end inside one message. Nobody sends more than one or two

Unpack_State :: enum u8 { Whole, Cut, Full } // Cut: the end is missing, or damaged. Full: the limit was reached

// `encoding` as the header has it. What comes back belongs to the caller. ok: it could be opened, at least its beginning.
unpack :: proc(data: []u8, encoding: string, limit := UNPACK_MAX) -> (out: []u8, ok: bool) {
	if len(data) == 0 do return
	lower := strings.to_lower(encoding, context.temp_allocator)
	opened: [dynamic]u8
	state := Unpack_State.Cut
	switch {
	case strings.contains(lower, "gzip"):
		start := gzip_start(data) or_return
		opened, _, state = inflate(data[start:], limit)
	case strings.contains(lower, "deflate"):
		// Most servers wrap it in a two-byte header, some don't.
		has_header := len(data) > 2 && data[0] & 15 == 8 && (int(data[0]) << 8 | int(data[1])) % 31 == 0
		opened, _, state = inflate(has_header ? data[2:] : data, limit)
	case strings.contains(lower, "br"): opened, state = brotli_open(data, limit)
	}
	if len(opened) == 0 {
		delete(opened)
		return nil, state == .Whole
	}
	shrink(&opened)
	return opened[:], true
}

// Where the packed bytes begin (RFC 1952). The checksum behind them isn't looked at: what is damaged is shown as it is.
@(private = "file")
gzip_start :: proc(b: []u8) -> (at: int, ok: bool) {
	if len(b) < 11 || b[0] != 0x1f || b[1] != 0x8b || b[2] != 8 do return
	flags := b[3]
	at = 10
	if flags & 4 != 0 {
		if at + 2 > len(b) do return
		at += 2 + int(b[at]) | int(b[at + 1]) << 8
	}
	for flag in ([2]u8{8, 16}) do if flags & flag != 0 { // a name, a comment
		for at < len(b) && b[at] != 0 do at += 1
		at += 1
	}
	if flags & 2 != 0 do at += 2
	return at, at < len(b)
}

// One stream of DEFLATE, and what comes after it.
inflate :: proc(data: []u8, limit: int) -> (out: [dynamic]u8, rest: []u8, state: Unpack_State) {
	// The library reads bits of zero past the end, and what it makes of them was never sent. So there are bytes to read
	// there. When it gets that far, a second try with other ones shows what is only made of them.
	SPARE :: 8
	padded := make([]u8, len(data) + SPARE)
	defer delete(padded)
	copy(padded, data)
	once :: proc(padded: []u8, limit: int) -> (out: [dynamic]u8, used: int, err: compress.Error) {
		input := padded
		ctx := compress.init_context_from_slice(&input, output = &out)
		err = deflate.inflate_raw_from_context(&ctx, max_output_size = limit)
		return out, len(padded) - len(ctx.window), err
	}
	used: int
	err: compress.Error
	out, used, err = once(padded, limit)
	if err == nil && used <= len(data) do return out, data[used:], .Whole
	if err == compress.General_Error.Output_Too_Short do return out, nil, .Full
	for &b in padded[len(data):] do b = 0xff
	other, _, _ := once(padded, limit)
	defer delete(other)
	same := 0
	for same < min(len(out), len(other)) && out[same] == other[same] do same += 1
	resize(&out, same)
	return out, nil, .Cut
}

// ── A stream of messages ──

// What a later message says can point at an earlier one (RFC 7692), so the end of what came before is kept.
Inflater :: struct {
	history:    [dynamic]u8, // at most WINDOW_MAX
	packed:     [dynamic]u8, // of the message that is on its way
	told:       int, // of what it says, how much was handed out
	tried:      int, // how much there was when it was opened last
	has_failed: bool, // or was too large. Nothing after it can be read
}

inflater_free :: proc(z: ^Inflater, room: ^Body_Room) {
	room_give_back(room, len(z.packed))
	delete(z.history)
	delete(z.packed)
	z^ = {}
}

// False when there is no space for it.
inflater_add :: proc(z: ^Inflater, bytes: []u8, room: ^Body_Room) -> bool {
	if z.has_failed do return false
	got := len(z.packed) + len(bytes) > WS_PACKED_MAX ? 0 : room_take(room, len(bytes))
	append(&z.packed, ..bytes[:got])
	z.has_failed = got < len(bytes)
	return !z.has_failed
}

// What the message says since the last time. It belongs to the caller. One in many pieces is opened again from its start
// only when it has doubled, or a sender could keep Ice busy with tiny ones. Until then nothing new comes out.
inflater_open :: proc(z: ^Inflater, is_whole: bool, room: ^Body_Room) -> (fresh: []u8, ok: bool) {
	if z.has_failed do return
	if !is_whole && len(z.packed) < 2 * z.tried do return nil, true
	// The sender leaves the first four bytes out at the end of every message. The others say that nothing follows.
	END := [9]u8{0, 0, 0xff, 0xff, 1, 0, 0, 0xff, 0xff}
	rest := make([dynamic]u8, 0, len(z.packed) + len(END))
	defer delete(rest)
	append(&rest, ..z.packed[:])
	if is_whole do append(&rest, ..END[:])
	said := make([dynamic]u8, 0, len(z.history) + 256)
	defer delete(said)
	append(&said, ..z.history[:])
	before := len(z.history)

	left := rest[:]
	parts: for part := 0; ; part += 1 {
		if part == WS_PARTS_MAX { z.has_failed = true; break }
		// What was said before is put in front as a block that isn't packed. The library has no other way to know it.
		back := said[max(0, len(said) - WINDOW_MAX):]
		input := make([dynamic]u8, 0, 5 + len(back) + len(left))
		defer delete(input)
		n := u16(len(back))
		append(&input, 0, u8(n), u8(n >> 8), ~u8(n), ~u8(n >> 8))
		append(&input, ..back)
		append(&input, ..left)
		out, after, state := inflate(input[:], len(back) + WS_OPENED_MAX - (len(said) - before))
		defer delete(out)
		if len(out) > len(back) do append(&said, ..out[len(back):])
		switch state {
		case .Full: z.has_failed = true; break parts
		case .Cut: z.has_failed = is_whole; break parts
		case .Whole:
			// Some end their stream with each message.
			if len(after) <= (is_whole ? len(END) : 0) do break parts
			left = left[len(left) - len(after):]
		}
	}
	if z.has_failed do return
	told := min(before + z.told, len(said))
	fresh = make([]u8, len(said) - told)
	copy(fresh, said[told:])
	z.told, z.tried = len(said) - before, len(z.packed)
	if is_whole {
		clear(&z.history)
		append(&z.history, ..said[max(0, len(said) - WINDOW_MAX):])
		room_give_back(room, len(z.packed))
		clear(&z.packed)
		if cap(z.packed) > 64 * 1024 do shrink(&z.packed)
		z.told, z.tried = 0, 0
	}
	return fresh, true
}
