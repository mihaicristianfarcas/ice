package ice

import "core:encoding/endian"
import "core:hash"

// At first the record was a file of its own kind, `connections`: only ever written at its end, one piece for each
// connection that was over. A piece has its length and a sum in front, so when the power went in the middle of one,
// everything before it is still good. This reads such a file once, and then it goes.

RECORD_MAGIC :: "ICEODIN1"
PIECE_MAX :: 64 * 1024

// Checks every length. After the first wrong one everything reads as empty, and `is_bad` says so.
@(private = "file")
Reader :: struct { bytes: []u8, is_bad: bool }

@(private = "file")
take :: proc(r: ^Reader, n: int) -> []u8 {
	if n < 0 || n > len(r.bytes) || r.is_bad { r.is_bad = true; return nil }
	defer r.bytes = r.bytes[n:]
	return r.bytes[:n]
}

@(private = "file")
take_byte :: proc(r: ^Reader) -> u8 {
	b := take(r, 1)
	return len(b) == 1 ? b[0] : 0
}

@(private = "file")
take_number :: proc(r: ^Reader) -> (v: u64) {
	for shift := uint(0); shift < 64; shift += 7 {
		b := take_byte(r)
		v |= u64(b & 0x7f) << shift
		if b & 0x80 == 0 do return v
	}
	r.is_bad = true
	return 0
}

@(private = "file")
take_moment :: proc(r: ^Reader) -> f64 {
	b := take(r, 8)
	if len(b) != 8 do return 0
	v := transmute(f64)endian.unchecked_get_u64le(b)
	// Before 1970 or far away, or no number at all: then the rest can't be right either.
	if !(v >= 0 && v < 1e11) { r.is_bad = true; return 0 }
	return v
}

@(private = "file")
take_text :: proc(r: ^Reader) -> string {
	n := take_number(r)
	if n > 4_000 { r.is_bad = true; return "" }
	return string(take(r, int(n)))
}

@(private = "file")
take_address :: proc(r: ^Reader) -> (a: Address) {
	n := int(take_byte(r))
	if n != 4 && n != 16 { r.is_bad = true; return }
	b := take(r, n)
	copy(a.bytes[:], b)
	a.is_v6 = n == 16
	return
}

FLOW_FORMAT :: 1

// Every text and the flow itself are new, so it can go into a store or to `flow_discard`.
flow_read :: proc(bytes: []u8) -> (f: ^Flow, ok: bool) {
	r := Reader{bytes = bytes}
	if take_byte(&r) != FLOW_FORMAT do return
	f = new(Flow)
	p := new(Program)
	f.program = p
	defer if !ok { flow_discard(f); f = nil }
	for text in ([?]^string{&p.path, &p.name, &p.command, &p.parents, &p.parent, &p.file_name}) do text^ = visible(take_text(&r), 4_000, context.allocator)
	p.pid = i32(min(take_number(&r), u64(max(i32))))
	p.changed_at = take_moment(&r)
	f.host = visible(take_text(&r), 300, context.allocator)
	f.started, f.last_moved, f.ended, f.secured_at = take_moment(&r), take_moment(&r), take_moment(&r), take_moment(&r)
	f.out, f.inn = take_number(&r), take_number(&r)
	f.lookup.asked_at, f.lookup.answered_at = take_moment(&r), take_moment(&r)
	f.lookup.server = take_address(&r)
	f.lookup.addresses = int(min(take_number(&r), 1_000))
	f.local, f.remote = take_address(&r), take_address(&r)
	f.local_port, f.remote_port = u16(min(take_number(&r), 65_535)), u16(min(take_number(&r), 65_535))
	bits := take_number(&r)
	f.transport = bits & 1 != 0 ? .UDP : .TCP
	f.is_inbound, f.is_uncounted, f.was_open, f.greeting = bits & 2 != 0, bits & 4 != 0, bits & 8 != 0, bits & 16 != 0
	p.is_system = bits & 32 != 0
	if bits & 64 != 0 do f.flags += {.On_Schedule}
	f.activity.step = f32(take_moment(&r))
	n := take_number(&r)
	if n > SAMPLES_MAX || r.is_bad do return
	for _ in 0 ..< n {
		s := Sample{offset = f32(take_moment(&r))}
		s.out, s.inn = take_number(&r), take_number(&r)
		append(&f.activity.samples, s)
	}
	f.state = .Closed
	if r.is_bad || f.started <= 0 || f.ended < f.started || f.last_moved < f.started do return
	// Who an address belongs to comes from the table, which is newer than the record.
	f.owner = owner_of(f.remote)
	return f, true
}

// The pieces that are whole. `good`: how many bytes of the file they fill.
record_old_read :: proc(bytes: []u8, flows: ^[dynamic]^Flow) -> (good: int) {
	if len(bytes) < len(RECORD_MAGIC) || string(bytes[:len(RECORD_MAGIC)]) != RECORD_MAGIC do return 0
	at := len(RECORD_MAGIC)
	for at + 8 <= len(bytes) {
		size, sum := int(endian.unchecked_get_u32le(bytes[at:])), endian.unchecked_get_u32le(bytes[at + 4:])
		if size > PIECE_MAX || at + 8 + size > len(bytes) do break
		piece := bytes[at + 8:][:size]
		if hash.crc32(piece) != sum do break
		if f, ok := flow_read(piece); ok do append(flows, f)
		at += 8 + size
	}
	return at
}
