package ice

import "core:strconv"
import "core:strings"
import "core:unicode/utf16"
import "core:unicode/utf8"

// JSON whose fields stay in the order they were written in, as short as it can be: whoever reads it pays for every word.
//
// Names, addresses and contents come from strangers. Written out here, they have lost everything that can't be seen, so that
// nothing is said to a program that a person looking at the same answer wouldn't notice. All of it lives in the temporary
// allocator.

Json :: union { bool, i64, f64, string, []Json, []Json_Field } // nil: null
Json_Field :: struct { name: string, value: Json }
Json_Object :: [dynamic]Json_Field

JSON_DEPTH_MAX :: 64

json_object :: proc() -> Json_Object { return make(Json_Object, context.temp_allocator) }

// Fields without a value are left out.
json_put :: proc(to: ^Json_Object, name: string, value: Json) { if value != nil do append(to, Json_Field{name, value}) }

json_amount :: proc(bytes: u64) -> Json { return i64(min(bytes, u64(max(i64)))) }

json_of :: proc(fields: ..Json_Field) -> Json {
	o := json_object()
	for f in fields do json_put(&o, f.name, f.value)
	return o[:]
}

json_list :: proc(items: ..Json) -> Json {
	list := make([]Json, len(items), context.temp_allocator)
	copy(list, items)
	return list
}

// Null when there is nothing in it, so that the field goes.
json_texts :: proc(texts: []string) -> Json {
	if len(texts) == 0 do return nil
	list := make([]Json, len(texts), context.temp_allocator)
	for text, i in texts do list[i] = text
	return list
}

json_get :: proc(j: Json, name: string) -> Json {
	fields, _ := j.([]Json_Field)
	for f in fields do if f.name == name do return f.value
	return nil
}

json_has :: proc(j: Json, name: string) -> bool {
	fields, _ := j.([]Json_Field)
	for f in fields do if f.name == name do return true
	return false
}

json_text :: proc(j: Json) -> string { text, _ := j.(string); return text }

// ── Writing ──

// On one line, as the messages between an agent and its tools have to be.
json_line :: proc(j: Json) -> string { return json_write(j, -1) }

// One field per line, for people.
json_page :: proc(j: Json) -> string { return json_write(j, 0) }

@(private = "file")
json_write :: proc(j: Json, indent: int) -> string {
	b := strings.builder_make(context.temp_allocator)
	write_value(&b, j, indent)
	return strings.to_string(b)
}

@(private = "file")
write_break :: proc(b: ^strings.Builder, indent: int) {
	if indent < 0 do return
	strings.write_byte(b, '\n')
	for _ in 0 ..< indent do strings.write_string(b, "  ")
}

@(private = "file")
write_value :: proc(b: ^strings.Builder, j: Json, indent: int) {
	deeper := indent < 0 ? -1 : indent + 1
	switch v in j {
	case bool: strings.write_string(b, v ? "true" : "false")
	case i64: strings.write_i64(b, v)
	case f64: write_real(b, v)
	case string: write_text(b, v)
	case []Json:
		strings.write_byte(b, '[')
		for item, i in v {
			if i > 0 do strings.write_byte(b, ',')
			write_break(b, deeper)
			write_value(b, item, deeper)
		}
		if len(v) > 0 do write_break(b, indent)
		strings.write_byte(b, ']')
	case []Json_Field:
		strings.write_byte(b, '{')
		for f, i in v {
			if i > 0 do strings.write_byte(b, ',')
			write_break(b, deeper)
			write_text(b, f.name)
			strings.write_string(b, indent < 0 ? ":" : ": ")
			write_value(b, f.value, deeper)
		}
		if len(v) > 0 do write_break(b, indent)
		strings.write_byte(b, '}')
	case: strings.write_string(b, "null")
	}
}

@(private = "file")
write_real :: proc(b: ^strings.Builder, v: f64) {
	if v - v != 0 { strings.write_string(b, "null"); return } // endless, or no number at all
	if abs(v) < 1e15 && v == f64(i64(v)) { strings.write_i64(b, i64(v)); return }
	buf: [400]u8
	is_plain := abs(v) >= 1e-5 && abs(v) < 1e15
	strings.write_string(b, strings.trim_prefix(strconv.write_float(buf[:], v, is_plain ? 'f' : 'e', -1, 64), "+"))
}

@(private = "file")
write_text :: proc(b: ^strings.Builder, text: string) {
	strings.write_byte(b, '"')
	for r in visible(text, max(int), keeps_lines = true) {
		switch r {
		case '"': strings.write_string(b, `\"`)
		case '\\': strings.write_string(b, `\\`)
		case '\n': strings.write_string(b, `\n`)
		case '\t': strings.write_string(b, `\t`)
		case: strings.write_rune(b, r)
		}
	}
	strings.write_byte(b, '"')
}

// ── Reading ──

@(private = "file")
Json_Reader :: struct { text: string, at: int }

// All of it has to be JSON. Its texts are its own.
json_read :: proc(text: string) -> (j: Json, ok: bool) {
	if !utf8.valid_string(text) do return
	r := Json_Reader{text = text}
	j = read_value(&r, 0) or_return
	skip(&r)
	return j, r.at == len(text)
}

@(private = "file")
skip :: proc(r: ^Json_Reader) {
	for r.at < len(r.text) {
		switch r.text[r.at] {
		case ' ', '\t', '\n', '\r': r.at += 1
		case: return
		}
	}
}

@(private = "file")
peek :: proc(r: ^Json_Reader) -> u8 { return r.at < len(r.text) ? r.text[r.at] : 0 }

@(private = "file")
take :: proc(r: ^Json_Reader, c: u8) -> bool {
	if peek(r) != c do return false
	r.at += 1
	return true
}

@(private = "file")
read_value :: proc(r: ^Json_Reader, depth: int) -> (j: Json, ok: bool) {
	if depth > JSON_DEPTH_MAX do return
	skip(r)
	switch peek(r) {
	case '{':
		r.at += 1
		o := json_object()
		skip(r)
		if take(r, '}') do return o[:], true
		for {
			skip(r)
			name := read_text(r) or_return
			skip(r)
			if !take(r, ':') do return
			value := read_value(r, depth + 1) or_return
			append(&o, Json_Field{name, value})
			skip(r)
			if take(r, ',') do continue
			return o[:], take(r, '}')
		}
	case '[':
		r.at += 1
		list := make([dynamic]Json, context.temp_allocator)
		skip(r)
		if take(r, ']') do return list[:], true
		for {
			append(&list, read_value(r, depth + 1) or_return)
			skip(r)
			if take(r, ',') do continue
			return list[:], take(r, ']')
		}
	case '"': return read_text(r)
	case '-', '0' ..= '9': return read_number(r)
	}
	for word in ([?]string{"true", "false", "null"}) do if strings.has_prefix(r.text[r.at:], word) {
		r.at += len(word)
		return word == "null" ? nil : Json(word == "true"), true
	}
	return
}

@(private = "file")
read_digits :: proc(r: ^Json_Reader) -> bool {
	start := r.at
	for peek(r) >= '0' && peek(r) <= '9' do r.at += 1
	return r.at > start
}

@(private = "file")
read_number :: proc(r: ^Json_Reader) -> (j: Json, ok: bool) {
	start := r.at
	take(r, '-')
	if !take(r, '0') && !read_digits(r) do return
	is_whole := true
	if take(r, '.') { is_whole = false; if !read_digits(r) do return }
	if take(r, 'e') || take(r, 'E') {
		is_whole = false
		if !take(r, '-') do take(r, '+')
		if !read_digits(r) do return
	}
	text := r.text[start:r.at]
	if is_whole do if n, is_i64 := strconv.parse_i64_of_base(text, 10); is_i64 do return n, true
	return strconv.parse_f64(text)
}

@(private = "file")
read_text :: proc(r: ^Json_Reader) -> (text: string, ok: bool) {
	if !take(r, '"') do return
	b := strings.builder_make(context.temp_allocator)
	for r.at < len(r.text) {
		start := r.at
		for r.at < len(r.text) && r.text[r.at] >= 0x20 && r.text[r.at] != '"' && r.text[r.at] != '\\' do r.at += 1
		strings.write_string(&b, r.text[start:r.at])
		if take(r, '"') do return strings.to_string(b), true
		if !take(r, '\\') do return
		c := peek(r)
		r.at += 1
		switch c {
		case '"', '\\', '/': strings.write_byte(&b, c)
		case 'b': strings.write_byte(&b, 8)
		case 'f': strings.write_byte(&b, 12)
		case 'n': strings.write_byte(&b, '\n')
		case 'r': strings.write_byte(&b, '\r')
		case 't': strings.write_byte(&b, '\t')
		case 'u':
			first := read_unit(r) or_return
			if !utf16.is_surrogate(first) { strings.write_rune(&b, first); continue }
			// A character that takes two. Half of one means nothing.
			if !take(r, '\\') || !take(r, 'u') do return
			both := utf16.decode_surrogate_pair(first, read_unit(r) or_return)
			if both == utf8.RUNE_ERROR do return
			strings.write_rune(&b, both)
		case: return
		}
	}
	return
}

@(private = "file")
read_unit :: proc(r: ^Json_Reader) -> (unit: rune, ok: bool) {
	if len(r.text) - r.at < 4 do return
	for c in transmute([]u8)r.text[r.at:][:4] {
		digit := hex_digit(c)
		if digit < 0 do return
		unit = unit << 4 | rune(digit)
	}
	r.at += 4
	return unit, true
}
