package ice

import "core:encoding/endian"
import "core:fmt"
import "core:math"
import "core:strings"
import "core:unicode/utf8"

// Protocol Buffers and gRPC, without the description that says what the fields are called. They only carry numbers.

PROTOBUF_DEPTH_MAX :: 6
PROTOBUF_FIELDS_MAX :: 512 // in each message. The others are left out
@(private = "file")
GRPC_FRAMES_MAX :: 32
@(private = "file")
GRPC_OPENED_MAX :: 1024 * 1024

// What a value is, as far as that shows: a number, letters, a message of its own, or just bytes.
Protobuf_Value :: union { u64, Protobuf_Double, Protobuf_Float, string, []u8, []Protobuf_Field }
Protobuf_Double :: distinct u64 // eight bytes, not always a fraction
Protobuf_Float :: distinct u32
Protobuf_Field :: struct { number: u32, value: Protobuf_Value }

// Everything points into `b`, or is in the temporary allocator. Not ok when it isn't one from the first byte to the last.
protobuf_parse :: proc(b: []u8, depth := 0) -> (fields: []Protobuf_Field, is_cut, ok: bool) {
	found := make([dynamic]Protobuf_Field, context.temp_allocator)
	rest := b
	for len(rest) > 0 {
		if len(found) == PROTOBUF_FIELDS_MAX {
			is_cut = true
			break
		}
		tag := protobuf_number(&rest) or_return
		number := tag >> 3
		if number < 1 || number > 536_870_911 do return
		value: Protobuf_Value
		switch tag & 7 {
		case 0: value = protobuf_number(&rest) or_return
		case 1:
			if len(rest) < 8 do return
			value = Protobuf_Double(endian.unchecked_get_u64le(rest))
			rest = rest[8:]
		case 5:
			if len(rest) < 4 do return
			value = Protobuf_Float(endian.unchecked_get_u32le(rest))
			rest = rest[4:]
		case 2:
			size := protobuf_number(&rest) or_return
			if size > u64(len(rest)) do return
			inside := rest[:size]
			rest = rest[size:]
			is_inside_cut: bool
			value, is_inside_cut = protobuf_guess(inside, depth)
			is_cut |= is_inside_cut
		case: return
		}
		append(&found, Protobuf_Field{u32(number), value})
	}
	return found[:], is_cut, true
}

@(private = "file")
protobuf_guess :: proc(b: []u8, depth: int) -> (value: Protobuf_Value, is_cut: bool) {
	is_text := utf8.valid_string(string(b))
	if len(b) == 0 || is_text && looks_like_letters(b) do return string(b), false
	if depth < PROTOBUF_DEPTH_MAX && len(b) >= 2 {
		if fields, is_inside_cut, ok := protobuf_parse(b, depth + 1); ok && looks_like_message(fields) do return fields, is_inside_cut
	}
	for c in b do if c < 0x20 && c != '\t' && c != '\n' && c != '\r' do is_text = false
	return is_text ? Protobuf_Value(string(b)) : Protobuf_Value(b), false
}

@(private = "file")
protobuf_number :: proc(rest: ^[]u8) -> (n: u64, ok: bool) {
	for c, i in rest[:min(10, len(rest))] {
		if i == 9 && c > 1 do return
		n |= u64(c & 0x7f) << uint(7 * i)
		if c < 0x80 {
			rest^ = rest[i + 1:]
			return n, true
		}
	}
	return
}

@(private = "file")
looks_like_letters :: proc(b: []u8) -> bool {
	letters := 0
	for c in b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f do return false
		if c >= 0x20 && c < 0x7f do letters += 1
	}
	if len(b) > 2 do return letters * 2 >= len(b)
	// One or two bytes could as well be a tiny message.
	for c in b do switch c {
	case 'A' ..= 'Z', 'a' ..= 'z', '0' ..= '9':
	case: return false
	}
	return true
}

// Real ones have small numbers.
@(private = "file")
looks_like_message :: proc(fields: []Protobuf_Field) -> bool {
	small := 0
	for f in fields do if f.number <= 10_000 do small += 1
	return len(fields) > 0 && small * 2 >= len(fields)
}

// The messages of a gRPC body, each with its length in front of it. Not ok unless they fill all of it.
@(private = "file")
Grpc_Frame :: struct { message: []u8, was_packed: bool }

@(private = "file")
grpc_frames :: proc(b: []u8) -> (frames: []Grpc_Frame, ok: bool) {
	context.allocator = context.temp_allocator
	found := make([dynamic]Grpc_Frame)
	budget := GRPC_OPENED_MAX
	for rest := b; len(rest) > 0; {
		if len(rest) < 5 || rest[0] > 1 || len(found) == GRPC_FRAMES_MAX do return
		size := int(endian.unchecked_get_u32be(rest[1:]))
		if size > len(rest) - 5 do return
		f := Grpc_Frame{rest[5:][:size], rest[0] == 1}
		if f.was_packed && budget > 0 do if opened, is_open := unpack(f.message, "gzip", budget); is_open {
			f.message = opened
			budget -= len(opened)
		}
		append(&found, f)
		rest = rest[5 + size:]
	}
	return found[:], len(found) > 0
}

// False, and nothing written, when it isn't one. Without a type that says so, it has to look very much like one.
layout_protobuf :: proc(l: ^Layout, data: []u8, type: string) -> bool {
	if len(data) == 0 do return false
	is_grpc := strings.contains(type, "application/grpc")
	is_known := is_grpc || strings.contains(type, "proto") || strings.contains(type, "grpc")
	if is_grpc || !is_known {
		frames, ok := grpc_frames(data)
		if ok && !is_known do for f in frames {
			fields, _, is_message := protobuf_parse(f.message)
			if !is_message || !looks_like_message(fields) do ok = false
		}
		if ok {
			l.kind = .Fields
			for f, i in frames {
				layout_put(l, fmt.tprintf("%s// gRPC Frame #%d (%d B%s)\n", i == 0 ? "" : "\n\n", i + 1, len(f.message), f.was_packed ? ", gzip" : ""))
				fields, is_cut, is_message := protobuf_parse(f.message)
				l.is_cut |= is_cut
				switch {
				case len(f.message) == 0: layout_put(l, "{}")
				case is_message && len(fields) > 0: layout_fields(l, fields, 0)
				case: layout_put(l, hex_dump(f.message, allocator = context.temp_allocator))
				}
			}
			return true
		}
	}
	fields, is_cut, ok := protobuf_parse(data)
	if !ok || len(fields) == 0 || !is_known && !looks_like_message(fields) do return false
	l.kind, l.is_cut = .Fields, is_cut
	layout_put(l, fmt.tprintf("// Protobuf Wire Decode (%d B, %d fields)\n", len(data), len(fields)))
	layout_fields(l, fields, 0)
	return true
}

@(private = "file")
layout_fields :: proc(l: ^Layout, fields: []Protobuf_Field, depth: int) {
	for f, i in fields {
		if i > 0 do layout_put(l, "\n")
		for _ in 0 ..< depth do layout_put(l, "  ")
		if inside, is_message := f.value.([]Protobuf_Field); is_message {
			layout_name(l, fmt.tprint(f.number))
			layout_put(l, " {\n")
			layout_fields(l, inside, depth + 1)
			layout_line(l, depth)
			layout_put(l, "}")
			continue
		}
		layout_name(l, fmt.tprintf("%d:", f.number))
		layout_put(l, " ")
		switch v in f.value {
		case u64:
			layout_put(l, fmt.tprint(v))
			// Some fields count up from zero in both directions.
			signed := i64(v >> 1) ~ -i64(v & 1)
			if v > 1_000 && signed > -10_000_000 && signed < 10_000_000 do layout_put(l, fmt.tprintf("  // varint (sint: %d)", signed))
		case Protobuf_Double:
			d := transmute(f64)v
			is_likely := abs(d) > 1e-6 && abs(d) < 1e12
			layout_put(l, is_likely ? fmt.tprintf("0x%016x  // double: %.6g", u64(v), d) : fmt.tprintf("0x%016x  // fixed64", u64(v)))
		case Protobuf_Float:
			d := transmute(f32)v
			is_likely := abs(d) > 1e-5 && abs(d) < 1e9 && !math.is_nan(d)
			layout_put(l, is_likely ? fmt.tprintf("0x%08x  // float: %.5g", u32(v), d) : fmt.tprintf("0x%08x  // fixed32", u32(v)))
		case string:
			layout_put(l, `"`)
			for rest := v; len(rest) > 0; {
				at := strings.index_any(rest, "\\\"\n\r")
				layout_put(l, at < 0 ? rest : rest[:at])
				if at < 0 do break
				switch rest[at] {
				case '\n': layout_put(l, `\n`)
				case '\r': layout_put(l, `\r`)
				case:
					layout_put(l, `\`)
					layout_put(l, rest[at:at + 1])
				}
				rest = rest[at + 1:]
			}
			layout_put(l, `"`)
		case []u8:
			layout_put(l, "<")
			shown := strings.builder_make(context.temp_allocator)
			for c, n in v[:min(32, len(v))] {
				if n > 0 do strings.write_byte(&shown, ' ')
				write_hex(&shown, c)
			}
			layout_put(l, strings.to_string(shown))
			layout_put(l, fmt.tprintf(len(v) > 32 ? " … (%d B)>" : " (%d B)>", len(v)))
		case []Protobuf_Field:
		}
	}
}

// For tests: one field that holds a number, and one that holds letters, bytes or another message.
protobuf_put_number :: proc(to: ^[dynamic]u8, number: u32, value: u64) {
	protobuf_put(to, u64(number) << 3)
	protobuf_put(to, value)
}

protobuf_put_bytes :: proc(to: ^[dynamic]u8, number: u32, bytes: []u8) {
	protobuf_put(to, u64(number) << 3 | 2)
	protobuf_put(to, u64(len(bytes)))
	append(to, ..bytes)
}

@(private = "file")
protobuf_put :: proc(to: ^[dynamic]u8, n: u64) {
	n := n
	for ; n >= 0x80; n >>= 7 do append(to, u8(n) | 0x80)
	append(to, u8(n))
}
