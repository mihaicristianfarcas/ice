package ice

import "core:strconv"
import "core:strings"
import "core:unicode/utf8"

@(private = "file")
Next :: enum u8 { Value, First_Value, Name, First_Name, Colon, Comma }

@(private = "file")
Json :: struct {
	out:        ^Layout,
	b:          string,
	at, start:  int, // in the input, and where this began in the output
	inside:     [dynamic]u8, // the brackets that are still to come
	next:       Next,
	inline_end: int, // a short list, or one of only numbers, stays on one line up to here
}

// One value, or several after each other. False, and nothing written, if it isn't JSON after all.
layout_json :: proc(l: ^Layout, words: string) -> bool {
	j := Json{out = l, b = words, start = len(l.text)}
	j.inside.allocator = context.temp_allocator
	names := len(l.names)
	l.is_cut = false
	// Some sites put this in front so that other sites can't run their answers as a script.
	for guard in ([]string{")]}',", ")]}'", "while(1);", "for(;;);"}) do if strings.has_prefix(words, guard) {
		layout_put(l, guard)
		j.at = len(guard)
		break
	}
	is_json := true
	for {
		for j.at < len(j.b) && is_space(j.b[j.at]) do j.at += 1
		if j.at >= len(j.b) do break
		if !json_step(&j, j.b[j.at]) {
			is_json = false
			break
		}
	}
	if is_json && len(l.text) > j.start {
		l.is_cut |= len(j.inside) > 0
		return true
	}
	resize(&l.text, j.start)
	resize(&l.names, names)
	l.is_cut = false
	return false
}

@(private = "file")
is_space :: proc(c: u8) -> bool { return c == ' ' || c == '\t' || c == '\n' || c == 0x1e }

@(private = "file")
json_innermost :: proc(j: ^Json) -> u8 { return len(j.inside) == 0 ? 0 : j.inside[len(j.inside) - 1] }

@(private = "file")
json_step :: proc(j: ^Json, c: u8) -> bool {
	switch j.next {
	case .First_Value:
		if c != ']' do return json_value(j, c)
		json_close(j, c, true)
		return true
	case .Value: return json_value(j, c)
	case .First_Name, .Name:
		if c == '}' && j.next == .First_Name {
			json_close(j, c, true)
			return true
		}
		if c != '"' do return false
		layout_line(j.out, len(j.inside))
		layout_name(j.out, json_text(j), ":")
		layout_put(j.out, " ")
		j.next = .Colon
		return true
	case .Colon:
		if c != ':' do return false
		j.at += 1
		j.next = .Value
		return true
	case .Comma:
	}
	switch {
	case c == ']' || c == '}':
		if json_innermost(j) != c do return false
		json_close(j, c, false)
	case c == ',' && len(j.inside) > 0:
		layout_put(j.out, j.at < j.inline_end ? ", " : ",")
		j.at += 1
		j.next = json_innermost(j) == '}' ? .Name : .Value
	case: return len(j.inside) == 0 && json_value(j, c) // after one whole value, another one can follow
	}
	return true
}

@(private = "file")
json_value :: proc(j: ^Json, c: u8) -> bool {
	if len(j.inside) == 0 {
		if len(j.out.text) > j.start do layout_put(j.out, "\n")
	} else if json_innermost(j) == ']' && j.at >= j.inline_end {
		layout_line(j.out, len(j.inside))
	}
	switch c {
	case '{', '[':
		if c == '[' do j.inline_end = max(j.inline_end, json_short_list(j))
		layout_put(j.out, c == '{' ? "{" : "[")
		append(&j.inside, c + 2) // the bracket that closes it
		j.next = c == '{' ? .First_Name : .First_Value
		j.at += 1
		return true
	case '"': layout_put(j.out, json_text(j))
	case:
		word, ok := json_word(j)
		if !ok do return false
		layout_put(j.out, word)
	}
	j.next = .Comma
	return true
}

@(private = "file")
json_close :: proc(j: ^Json, c: u8, is_empty: bool) {
	pop(&j.inside)
	if !is_empty && j.at >= j.inline_end do layout_line(j.out, len(j.inside))
	layout_put(j.out, c == '}' ? "}" : "]")
	j.at += 1
	j.next = .Comma
}

// Where the list starting here ends, if it reads better on one line: a few short things, or only numbers. 0 when it doesn't.
@(private = "file")
json_short_list :: proc(j: ^Json) -> int {
	is_numbers := true
	for i := j.at + 1; i < len(j.b); i += 1 {
		switch j.b[i] {
		case '[', '{': return 0
		case ']': return is_numbers || i - j.at <= 72 ? i + 1 : 0 // past the bracket, so that this one still counts as inside
		case '"':
			is_numbers = false
			i += 1
			for i < len(j.b) && j.b[i] != '"' do i += j.b[i] == '\\' ? 2 : 1
		}
		if !is_numbers && i - j.at > 72 do return 0
	}
	return is_numbers ? len(j.b) + 1 : 0
}

// A number, true, false or null.
@(private = "file")
json_word :: proc(j: ^Json) -> (word: string, ok: bool) {
	start := j.at
	for j.at < len(j.b) && !is_space(j.b[j.at]) && strings.index_byte(",]}[{", j.b[j.at]) < 0 do j.at += 1
	word = j.b[start:j.at]
	switch word {
	case "": return
	case "true", "false", "null", "NaN", "Infinity", "-Infinity": return word, true
	}
	if word[0] == '-' || word[0] >= '0' && word[0] <= '9' {
		is_number := true
		for c in transmute([]u8)word do if !(c >= '0' && c <= '9') && strings.index_byte("+-.eE", c) < 0 do is_number = false
		if is_number do return word, true
	}
	if j.at < len(j.b) || len(j.inside) == 0 do return
	for whole in ([]string{"true", "false", "null"}) do if strings.has_prefix(whole, word) do return word, true
	return
}

// With its quotes. Letters written as codes become letters again.
@(private = "file")
json_text :: proc(j: ^Json) -> string {
	start := j.at
	has_codes := false
	j.at += 1
	for j.at < len(j.b) && j.b[j.at] != '"' {
		if j.b[j.at] == '\\' {
			has_codes = true
			j.at += 1
		}
		j.at += 1
	}
	if j.at >= len(j.b) {
		j.at = len(j.b)
		j.out.is_cut = true
	} else {
		j.at += 1
	}
	raw := j.b[start:j.at]
	return has_codes ? json_spell_out(raw) : raw
}

@(private = "file")
json_spell_out :: proc(raw: string) -> string {
	unit :: proc(raw: string, at: int) -> (n: rune, ok: bool) {
		if at + 6 > len(raw) || raw[at] != '\\' || raw[at + 1] != 'u' do return
		for c in transmute([]u8)raw[at + 2:at + 6] do if hex_digit(c) < 0 do return
		v, _ := strconv.parse_uint(raw[at + 2:at + 6], 16)
		return rune(v), true
	}
	out := make([dynamic]u8, 0, len(raw), context.temp_allocator)
	for i := 0; i < len(raw); {
		if raw[i] != '\\' || i + 1 >= len(raw) {
			append(&out, raw[i])
			i += 1
			continue
		}
		if raw[i + 1] == '/' {
			append(&out, '/')
			i += 2
			continue
		}
		code, is_code := unit(raw, i)
		size := is_code ? 6 : 2
		if is_code && code >= 0xd800 && code < 0xdc00 do if low, has_low := unit(raw, i + 6); has_low && low >= 0xdc00 && low < 0xe000 {
			code = 0x10000 + (code - 0xd800) << 10 + (low - 0xdc00)
			size = 12
		}
		if is_code && utf8.valid_rune(code) && code != '"' && code != '\\' && rune_is_showable(code) {
			letter, count := utf8.encode_rune(code)
			append(&out, ..letter[:count])
		} else {
			append(&out, raw[i:min(i + size, len(raw))])
		}
		i += size
	}
	return string(out[:])
}
