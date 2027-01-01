package ice

import "base:runtime"
import "core:bytes"
import "core:fmt"
import "core:strings"
import "core:unicode"
import "core:unicode/utf16"
import "core:unicode/utf8"

// What went over the wire, laid out to be read: one thing per line, indented by where it belongs.
//
// Only spaces, line breaks and written-out characters are added. Order, numbers and spelling stay as they were sent, and
// something that was cut off is laid out as far as it goes.

Readable_Kind :: enum u8 { Nothing, Text, Json, Form, Events, Page, Code, Fields, Upload, Conversation, Bytes }

Readable_Span :: struct { from, to: int } // bytes of the text

Readable :: struct {
	kind:    Readable_Kind,
	text:    string,
	names:   []Readable_Span, // the names of things, so that they can be told from what they name. In order
	title:   string, // what it is, in words: "JSON", "A PNG picture", "Not text". Never freed
	packing: string, // still packed this way, because Ice can't open it, so the text shows its bytes
	size:    int, // of what was given
	is_cut:  bool, // it stops in the middle, so this is only the beginning
}

readable_free :: proc(r: ^Readable, allocator := context.allocator) {
	delete(r.text, allocator)
	delete(r.names, allocator)
	delete(r.packing, allocator)
	r^ = {}
}

// One body, with what its headers say about it, "" for what they don't. Bodies that Ice kept are at most `BODY_MAX` long, and
// laying out one of those takes a few milliseconds.
readable_make :: proc(data: []u8, type := "", encoding := "", allocator := context.allocator) -> Readable {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = allocator == context.temp_allocator)
	out := layout_make()
	layout_body(&out, data, strings.to_lower(type, context.temp_allocator), strings.to_lower(encoding, context.temp_allocator))
	return layout_finish(&out, len(data), allocator)
}

// The part of an address after the question mark.
readable_query :: proc(query: string, allocator := context.allocator) -> Readable {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = allocator == context.temp_allocator)
	out := layout_make()
	layout_form(&out, valid_text(transmute([]u8)query, context.temp_allocator))
	return layout_finish(&out, len(query), allocator)
}

// As it is, byte by byte.
readable_bytes :: proc(data: []u8, allocator := context.allocator) -> Readable {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = allocator == context.temp_allocator)
	out := layout_make()
	layout_bytes(&out, data)
	return layout_finish(&out, len(data), allocator)
}

// One side of a recorded conversation: requests or answers with their headers, or anything else.
readable_conversation :: proc(data: []u8, allocator := context.allocator) -> Readable {
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD(ignore = allocator == context.temp_allocator)
	out := layout_make()
	is_http := http_looks_like_request(data) || http_looks_like_answer(data)
	for rest := data; len(rest) > 0; {
		is_request := http_looks_like_request(rest)
		END := "\r\n\r\n"
		end := bytes.index(rest, transmute([]u8)END)
		if !is_request && !http_looks_like_answer(rest) || end < 0 {
			layout_apart(&out)
			layout_body(&out, rest, "", "")
			break
		}
		layout_apart(&out)
		type, encoding := layout_head(&out, rest[:end], true)
		// A whole message says where the next one starts. Without its end, what is there is the rest of this one.
		_, body, length, is_whole := http_message_parse(rest, is_request, max(len(rest), UNPACK_MAX))
		if !is_whole do body = rest[end + 4:]
		if len(body) > 0 {
			layout_apart(&out)
			layout_body(&out, body, type, encoding)
		}
		if !is_whole || length <= 0 do break
		rest = rest[length:]
	}
	if is_http && len(out.text) > 0 do out.kind = .Conversation
	return layout_finish(&out, len(data), allocator)
}

// What to say beside a body of which `kept` bytes of `total` are here, "" for nothing. In the temporary allocator.
readable_note :: proc(r: ^Readable, kept, total: int) -> string {
	if r.packing != "" do return fmt.tprintf("Packed with %s, which Ice can’t open, so these are its bytes", r.packing)
	if r.kind == .Bytes do return fmt.tprintf("%s, so these are its bytes", r.title)
	if kept < total do return fmt.tprintf("The first %s", words_bytes(u64(max(0, kept))))
	return r.is_cut ? "Only the beginning" : ""
}

// ── Writing ──

// Where everything is laid out, in the temporary allocator.
Layout :: struct {
	text:    [dynamic]u8,
	names:   [dynamic]Readable_Span,
	kind:    Readable_Kind,
	title:   string,
	packing: string,
	is_cut:  bool,
}

LAYOUT_DEEPEST :: 30 // deeper than this everything lines up: a made-up answer could nest a hundred thousand times

layout_make :: proc() -> (l: Layout) {
	l.text.allocator, l.names.allocator = context.temp_allocator, context.temp_allocator
	return
}

@(private = "file")
layout_finish :: proc(l: ^Layout, size: int, allocator: runtime.Allocator) -> (r: Readable) {
	r.kind, r.title, r.size, r.is_cut = l.kind, l.title, size, l.is_cut
	if r.title == "" do r.title = readable_title(l.kind)
	r.text = strings.clone(string(l.text[:]), allocator)
	if len(l.names) > 0 {
		r.names = make([]Readable_Span, len(l.names), allocator)
		copy(r.names, l.names[:])
	}
	if l.packing != "" do r.packing = strings.clone(l.packing, allocator)
	return
}

@(private = "file")
readable_title :: proc(kind: Readable_Kind) -> string {
	switch kind {
	case .Nothing: return "Nothing"
	case .Text: return "Text"
	case .Json: return "JSON"
	case .Form: return "A form"
	case .Events: return "Events"
	case .Page: return "A page"
	case .Code: return "Code"
	case .Fields: return "Numbered fields"
	case .Upload: return "An upload"
	case .Conversation: return "A conversation"
	case .Bytes: return "Not text"
	}
	return ""
}

layout_put :: proc(l: ^Layout, text: string) {
	append(&l.text, text)
}

layout_name :: proc(l: ^Layout, parts: ..string) {
	from := len(l.text)
	for p in parts do layout_put(l, p)
	append(&l.names, Readable_Span{from, len(l.text)})
}

layout_line :: proc(l: ^Layout, depth: int) {
	BREAK := "\n                                                            "
	layout_put(l, BREAK[:1 + 2 * clamp(depth, 0, LAYOUT_DEEPEST)])
}

// An empty line before the next thing.
layout_apart :: proc(l: ^Layout) {
	if len(l.text) > 0 do layout_put(l, l.text[len(l.text) - 1] == '\n' ? "\n" : "\n\n")
}

// Something inside something else: every line of it goes as far in as it belongs.
layout_inside :: proc(l: ^Layout, other: ^Layout, depth: int) {
	from := 0
	names := other.names[:]
	rest := string(other.text[:])
	for line in strings.split_iterator(&rest, "\n") {
		layout_line(l, depth)
		start := len(l.text)
		for len(names) > 0 && names[0].from < from + len(line) {
			append(&l.names, Readable_Span{names[0].from - from + start, min(names[0].to, from + len(line)) - from + start})
			names = names[1:]
		}
		layout_put(l, line)
		from += len(line) + 1
	}
	l.is_cut = other.is_cut
}

// ── What it can be ──

@(private = "file")
layout_body :: proc(l: ^Layout, data: []u8, type, encoding: string) {
	if len(data) == 0 do return
	l.is_cut = false
	if (strings.contains(type, "grpc") || strings.contains(type, "proto")) && layout_protobuf(l, data, type) do return
	if strings.contains(type, "multipart/") && layout_parts(l, data, type) do return
	if words, ok := words_of(data, type); ok {
		layout_words(l, words, type)
		return
	}
	is_gzip := len(data) > 1 && data[0] == 0x1f && data[1] == 0x8b
	is_packed := encoding != "" && encoding != "identity" && (is_gzip || known_kind(data) == "")
	if is_packed {
		context.allocator = context.temp_allocator
		if opened, ok := unpack(data, encoding); ok {
			layout_body(l, opened, type, "")
			return
		}
	}
	if layout_plist(l, data) do return
	if layout_protobuf(l, data, type) do return
	layout_bytes(l, data)
	// Bodies are opened when they arrive, and then the header still says how they were packed. What Ice could have opened
	// isn't packed any more.
	if !is_packed do return
	can_open := strings.contains(encoding, "gzip") || strings.contains(encoding, "deflate") || strings.contains(encoding, "br") && brotli_can_open()
	if !can_open || is_gzip do l.packing = encoding == "br" ? "Brotli" : encoding
}

@(private = "file")
layout_bytes :: proc(l: ^Layout, data: []u8) {
	if len(data) == 0 do return
	layout_put(l, hex_dump(data, allocator = context.temp_allocator))
	l.kind, l.title, l.is_cut = .Bytes, known_kind(data), len(data) > HEX_DUMP_MAX
}

layout_words :: proc(l: ^Layout, words, type: string) {
	l.is_cut = false
	trimmed := strings.trim_left_space(words)
	start: u8 = trimmed == "" ? 0 : trimmed[0]
	if (strings.contains(type, "json") || start == '{' || start == '[' || strings.has_prefix(words, ")]}'")) && layout_json(l, words) {
		l.kind = .Json
		return
	}
	if strings.contains(type, "event-stream") || strings.has_prefix(words, "data:") || strings.has_prefix(words, "event:") {
		layout_events(l, words)
		return
	}
	if strings.contains(type, "x-www-form-urlencoded") {
		layout_form(l, words)
		return
	}
	l.kind = .Text
	// Written by a person, with lines of its own: left alone.
	if has_long_lines(words) {
		is_style := strings.contains(type, "css")
		if is_style || strings.contains(type, "javascript") || strings.contains(type, "ecmascript") {
			layout_code(l, words, is_style)
			return
		}
		if strings.contains(type, "html") || strings.contains(type, "xml") || start == '<' && !strings.contains(type, "plain") {
			is_page := strings.contains(type, "html") || strings.contains(strings.to_lower(words[:min(200, len(words))], context.temp_allocator), "<html")
			layout_markup(l, words, is_page)
			return
		}
	}
	layout_put(l, words)
}

// The text in it, unless it isn't text. The last letter may have been cut in half.
@(private = "file")
words_of :: proc(data: []u8, type: string) -> (words: string, ok: bool) {
	b := data
	switch {
	case len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff):
		units := make([]u16, len(b) / 2 - 1, context.temp_allocator)
		is_little := b[0] == 0xff
		for &u, i in units {
			first, second := u16(b[2 + 2 * i]), u16(b[3 + 2 * i])
			u = is_little ? second << 8 | first : first << 8 | second
		}
		text := make([]u8, len(units) * 3, context.temp_allocator)
		words = string(text[:utf16.decode_to_utf8(text, units)])
	case:
		if len(b) >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf do b = b[3:]
		words = string(b)
		if utf8.valid_string(words) do break
		if strings.contains(type, "8859-1") || strings.contains(type, "windows-1252") {
			words = western(b)
			break
		}
		at := len(b) - 1
		for at > max(0, len(b) - 3) && b[at] < 0xc0 do at -= 1
		if b[at] < 0xc0 || !utf8.valid_string(words[:at]) do return "", false
		words = words[:at]
	}
	if words == "" do return
	has_returns: bool
	for c in transmute([]u8)words do switch c {
	case '\t', '\n', '\f', 0x1e:
	case '\r': has_returns = true
	case 0 ..< 0x20: return "", false
	}
	if has_returns {
		words, _ = strings.replace_all(words, "\r\n", "\n", context.temp_allocator)
		words, _ = strings.replace_all(words, "\r", "\n", context.temp_allocator)
	}
	return words, true
}

@(private = "file")
western :: proc(b: []u8) -> string {
	// What Windows put where the standard has nothing.
	MORE := [32]rune{'€', 0xfffd, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', 0xfffd, 'Ž', 0xfffd, 0xfffd, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', 0xfffd, 'ž', 'Ÿ'}
	text := strings.builder_make(0, len(b) + 16, context.temp_allocator)
	for c in b do strings.write_rune(&text, c >= 0x80 && c < 0xa0 ? MORE[c - 0x80] : rune(c))
	return strings.to_string(text)
}

has_long_lines :: proc(text: string) -> bool {
	count := 0
	for c in transmute([]u8)text {
		count = c == '\n' ? 0 : count + 1
		if count > 120 do return true
	}
	return false
}

// What a file says it is in its first bytes, "" when that doesn't show.
@(private = "file")
known_kind :: proc(data: []u8) -> string {
	b := string(data[:min(12, len(data))])
	has :: strings.has_prefix
	switch {
	case has(b, "\x89PNG"): return "A PNG picture"
	case has(b, "\xff\xd8\xff"): return "A JPEG picture"
	case has(b, "GIF8"): return "A GIF picture"
	case has(b, "RIFF") && len(b) == 12 && b[8:] == "WEBP": return "A WebP picture"
	case len(b) == 12 && b[4:] == "ftypavif": return "An AVIF picture"
	case len(b) >= 8 && b[4:8] == "ftyp": return "A video"
	case has(b, "wOF2"), has(b, "wOFF"): return "A font"
	case has(b, "%PDF"): return "A PDF"
	case has(b, "PK\x03\x04"): return "A ZIP archive"
	case has(b, "\x1f\x8b"): return "A gzip archive"
	}
	return ""
}

// Whether it can be shown as it is. Marks that turn text around or hide it stay written as codes.
rune_is_showable :: proc(r: rune) -> bool { return unicode.is_graphic(r) && (r == ' ' || !unicode.is_white_space(r)) }

// ── Forms and headers ──

// "%20" as what it stands for. As it is when that wouldn't be text. In the temporary allocator, or part of what came in.
percent_decoded :: proc(text: string, plus_is_space: bool) -> string {
	if strings.index_any(text, "%+") < 0 do return text
	out := make([dynamic]u8, 0, len(text), context.temp_allocator)
	for i := 0; i < len(text); i += 1 {
		switch text[i] {
		case '+': append(&out, plus_is_space ? ' ' : '+')
		case '%':
			if i + 2 >= len(text) do return text
			high, low := hex_digit(text[i + 1]), hex_digit(text[i + 2])
			if high < 0 || low < 0 do return text
			append(&out, u8(high << 4 | low))
			i += 2
		case: append(&out, text[i])
		}
	}
	return utf8.valid_string(string(out[:])) ? string(out[:]) : text
}

// "city=Example+Town&days=2", one pair per line.
@(private = "file")
layout_form :: proc(l: ^Layout, words: string) {
	plain :: proc(side: string) -> string {
		text := percent_decoded(side, true)
		for r in text do if r != '\n' && r != '\t' && !rune_is_showable(r) do return side
		return text
	}
	l.kind = .Form
	is_first := true
	rest := words
	for pair in strings.split_multi_iterate(&rest, {"&", "\n"}) {
		if pair == "" do continue
		if !is_first do layout_put(l, "\n")
		is_first = false
		at := strings.index_byte(pair, '=')
		if at < 0 {
			layout_put(l, plain(pair))
			continue
		}
		layout_name(l, plain(pair[:at]), ":")
		layout_put(l, " ")
		layout_value(l, plain(pair[at + 1:]))
	}
}

@(private = "file")
layout_value :: proc(l: ^Layout, value: string) {
	if (strings.has_prefix(value, "{") || strings.has_prefix(value, "[")) && layout_json(l, value) do return
	layout_put(l, value)
}

// Server-sent events: "data: {…}", with what they carry laid out too.
@(private = "file")
layout_events :: proc(l: ^Layout, words: string) {
	l.kind = .Events
	is_first := true
	rest := words
	for {
		at := strings.index_byte(rest, '\n')
		line := at < 0 ? rest : rest[:at]
		if !is_first do layout_put(l, "\n")
		is_first = false
		if colon := strings.index_byte(line, ':'); colon > 0 {
			layout_name(l, line[:colon + 1])
			layout_put(l, " ")
			layout_value(l, strings.trim(line[colon + 1:], " \t"))
		} else {
			layout_put(l, line)
		}
		if at < 0 do return
		rest = rest[at + 1:]
	}
}

// Headers as they were sent. Says what two of them say, in lower case.
@(private = "file")
layout_head :: proc(l: ^Layout, head: []u8, has_first_line: bool) -> (type, encoding: string) {
	rest := valid_text(head, context.temp_allocator)
	for i := 0;; i += 1 {
		at := strings.index(rest, "\r\n")
		line := at < 0 ? rest : rest[:at]
		if i > 0 do layout_put(l, "\n")
		if colon := strings.index_byte(line, ':'); colon >= 0 && (i > 0 || !has_first_line) {
			layout_name(l, line[:colon + 1])
			layout_put(l, line[colon + 1:])
			value := strings.to_lower(strings.trim_space(line[colon + 1:]), context.temp_allocator)
			if strings.equal_fold(line[:colon], "content-type") do type = value
			if strings.equal_fold(line[:colon], "content-encoding") do encoding = value
		} else {
			layout_put(l, line)
		}
		if at < 0 do return
		rest = rest[at + 2:]
	}
}

// The parts of an upload, each with its headers. False when it isn't one after all.
@(private = "file")
layout_parts :: proc(l: ^Layout, data: []u8, type: string) -> bool {
	at := strings.index(type, "boundary=")
	if at < 0 do return false
	boundary := type[at + len("boundary="):]
	if end := strings.index_byte(boundary, ';'); end >= 0 do boundary = boundary[:end]
	boundary = strings.trim(boundary, "\" ")
	BREAK, END := "\r\n", "\r\n\r\n"
	line_end := bytes.index(data, transmute([]u8)BREAK)
	if boundary == "" || line_end < 2 do return false
	// The type was made lower case and the boundary is not, so it comes from the body, which starts with it.
	line := data[:line_end]
	if string(line[:2]) != "--" || strings.to_lower(string(line[2:]), context.temp_allocator) != boundary do return false
	next := bytes.concatenate({transmute([]u8)BREAK, line}, context.temp_allocator)
	before := len(l.text)
	for rest := data[line_end + 2:]; len(rest) > 0; {
		end := bytes.index(rest, next)
		part := end < 0 ? rest : rest[:end]
		if head := bytes.index(part, transmute([]u8)END); head >= 0 {
			layout_apart(l)
			kind, _ := layout_head(l, part[:head], false)
			inside := part[head + 4:]
			if words, ok := words_of(inside, kind); ok {
				layout_apart(l)
				layout_words(l, words, kind)
			} else {
				what := known_kind(inside)
				layout_put(l, fmt.tprintf("\n\n%s, %s", what == "" ? "Not text" : what, words_bytes(u64(len(inside)))))
			}
		}
		if end < 0 {
			l.is_cut = true
			break
		}
		rest = rest[end + len(next):]
		if bytes.has_prefix(rest, {'-', '-'}) do break
		rest = rest[min(2, len(rest)):]
	}
	l.kind = .Upload
	return len(l.text) > before
}
