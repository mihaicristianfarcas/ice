package ice

import "core:encoding/base64"
import "core:encoding/endian"
import "core:fmt"
import "core:strings"
import "core:unicode/utf16"

// Property lists in Apple's packed format, which its programs like to send. Shown the way the same list looks as a file.

@(private = "file")
PLIST_DEPTH_MAX :: 24
@(private = "file")
PLIST_THINGS_MAX :: 20_000 // one thing can be in many places, so a small file can be an endless one
@(private = "file")
PLIST_TEXT_MAX :: 1024 * 1024

@(private = "file")
Plist :: struct {
	b:                   []u8,
	offsets:             []u8,
	offset_size, id_size: int,
	things:              int,
}

// False, and nothing written, when it isn't one.
layout_plist :: proc(l: ^Layout, data: []u8) -> bool {
	if len(data) < 8 + 32 || string(data[:8]) != "bplist00" do return false
	end := data[len(data) - 32:]
	p := Plist{b = data[:len(data) - 32], offset_size = int(end[6]), id_size = int(end[7])}
	count, top, table := endian.unchecked_get_u64be(end[8:]), endian.unchecked_get_u64be(end[16:]), endian.unchecked_get_u64be(end[24:])
	if p.offset_size < 1 || p.offset_size > 8 || p.id_size < 1 || p.id_size > 8 || table > u64(len(p.b)) do return false
	if count == 0 || count > (u64(len(p.b)) - table) / u64(p.offset_size) || top >= count do return false
	p.offsets = p.b[table:][:int(count) * p.offset_size]
	before, names := len(l.text), len(l.names)
	layout_name(l, `<plist version="1.0">`)
	if !plist_thing(l, &p, int(top), 0) {
		resize(&l.text, before)
		resize(&l.names, names)
		l.is_cut = false
		return false
	}
	layout_line(l, 0)
	layout_name(l, "</plist>")
	l.kind, l.title = .Page, "A property list"
	return true
}

@(private = "file")
plist_number :: proc(b: []u8) -> (n: u64) {
	for c in b do n = n << 8 | u64(c)
	return
}

@(private = "file")
plist_simple :: proc(l: ^Layout, tag, text: string) {
	layout_name(l, "<", tag, ">")
	rest := text
	for len(rest) > 0 {
		at := strings.index_any(rest, "<&")
		layout_put(l, at < 0 ? rest : rest[:at])
		if at < 0 do break
		layout_put(l, rest[at] == '<' ? "&lt;" : "&amp;")
		rest = rest[at + 1:]
	}
	layout_name(l, "</", tag, ">")
}

// Not ok when the file contradicts itself.
@(private = "file")
plist_thing :: proc(l: ^Layout, p: ^Plist, id, depth: int, tag := "") -> bool {
	if (id + 1) * p.offset_size > len(p.offsets) do return false
	at := plist_number(p.offsets[id * p.offset_size:][:p.offset_size])
	if at >= u64(len(p.b)) do return false
	rest := p.b[at:]
	layout_line(l, depth)
	p.things += 1
	if depth > PLIST_DEPTH_MAX || p.things > PLIST_THINGS_MAX || len(l.text) > PLIST_TEXT_MAX {
		layout_put(l, "…")
		l.is_cut = true
		return true
	}
	kind, count := rest[0] >> 4, int(rest[0] & 15)
	rest = rest[1:]
	if kind >= 4 && kind != 8 && count == 15 {
		// The length is a number of its own.
		if len(rest) < 1 || rest[0] >> 4 != 1 || rest[0] & 15 > 3 do return false
		size := 1 << (rest[0] & 15)
		if len(rest) < 1 + size do return false
		n := plist_number(rest[1:][:size])
		if n > u64(len(p.b)) do return false
		count, rest = int(n), rest[1 + size:]
	}
	is_key := tag != ""
	if is_key && kind != 5 && kind != 6 do return false
	switch kind {
	case 0:
		switch count {
		case 0: layout_name(l, "<null/>")
		case 8: layout_name(l, "<false/>")
		case 9: layout_name(l, "<true/>")
		case: return false
		}
	case 1:
		size := 1 << uint(count)
		if count > 4 || size > len(rest) do return false
		// Sixteen bytes stand for what doesn't fit into eight with a sign.
		n := plist_number(rest[max(0, size - 8):size])
		plist_simple(l, "integer", size == 8 ? fmt.tprint(i64(n)) : fmt.tprint(n))
	case 2:
		if count == 2 && len(rest) >= 4 do plist_simple(l, "real", fmt.tprint(transmute(f32)u32(plist_number(rest[:4]))))
		else if count == 3 && len(rest) >= 8 do plist_simple(l, "real", fmt.tprint(transmute(f64)plist_number(rest[:8])))
		else do return false
	case 3:
		if count != 3 || len(rest) < 8 do return false
		seconds := transmute(f64)plist_number(rest[:8]) // since 2001
		plist_simple(l, "date", moment_text(seconds + 978_307_200))
	case 4:
		if count > len(rest) do return false
		text, _ := base64.encode(rest[:count], allocator = context.temp_allocator)
		plist_simple(l, "data", text)
	case 5:
		if count > len(rest) do return false
		plist_simple(l, is_key ? tag : "string", valid_text(rest[:count], context.temp_allocator))
	case 6:
		if count * 2 > len(rest) do return false
		units := make([]u16, count, context.temp_allocator)
		for &u, i in units do u = endian.unchecked_get_u16be(rest[2 * i:])
		text := make([]u8, count * 3, context.temp_allocator)
		plist_simple(l, is_key ? tag : "string", string(text[:utf16.decode_to_utf8(text, units)]))
	case 8:
		if count + 1 > len(rest) || count > 7 do return false
		plist_simple(l, "uid", fmt.tprint(plist_number(rest[:count + 1])))
	case 0xa, 0xc:
		if count * p.id_size > len(rest) do return false
		if count == 0 {
			layout_name(l, "<array/>")
			return true
		}
		layout_name(l, "<array>")
		for i in 0 ..< count do if !plist_inside(l, p, rest, i, depth) do return false
		layout_line(l, depth)
		layout_name(l, "</array>")
	case 0xd:
		if 2 * count * p.id_size > len(rest) do return false
		if count == 0 {
			layout_name(l, "<dict/>")
			return true
		}
		layout_name(l, "<dict>")
		for i in 0 ..< count do if !plist_inside(l, p, rest, i, depth, "key") || !plist_inside(l, p, rest, count + i, depth) do return false
		layout_line(l, depth)
		layout_name(l, "</dict>")
	case: return false
	}
	return true
}

@(private = "file")
plist_inside :: proc(l: ^Layout, p: ^Plist, ids: []u8, i, depth: int, tag := "") -> bool {
	if p.things > PLIST_THINGS_MAX || len(l.text) > PLIST_TEXT_MAX do return true // it has said so already
	id := plist_number(ids[i * p.id_size:][:p.id_size])
	return id < u64(len(p.offsets)) && plist_thing(l, p, int(id), depth + 1, tag)
}
