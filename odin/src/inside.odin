package ice

import "core:fmt"
import "core:mem/virtual"
import "core:strings"

// What was said on a connection: its requests, one request and its answer, its packets, one packet. The parts of the
// Talked stop, as in StopPanel, ExchangePanel and PacketPanel of the Mac app.

CELL :: 72 // short columns: a time, a method, a direction
INSIDE_ROWS_MAX :: 500 // of the newest packets. The Packets page has them all

// ── Bodies ──

CODE_TALLEST :: 320 // a longer body scrolls in its own box, so that the page stays where it is
CODE_LINE :: 17

@(private = "file")
Code_Line :: struct { from, to: int, indent: f32 }

// A body, laid out once and kept while it is shown. A long one has thousands of lines, and only those in sight are drawn.
Code_Box :: struct {
	arena:   virtual.Arena,
	text:    Readable,
	lines:   [dynamic]Code_Line,
	width:   f32,
	scroll:  Scroll,
	seen:    int, // the frame that drew it last
}

code_boxes_free :: proc(e: ^Explorer, unseen_only := false) {
	stale := make([dynamic]Id, context.temp_allocator)
	for id, box in e.code do if !unseen_only || ui.frame - box.seen > 2 { append(&stale, id); virtual.arena_destroy(&box.arena); free(box) }
	for id in stale do delete_key(&e.code, id)
}

// The box for this body, or a new one that the caller fills with what it says, in its arena.
code_box :: proc(e: ^Explorer, id: Id) -> (box: ^Code_Box, is_new: bool) {
	if known, ok := e.code[id]; ok { known.seen = ui.frame; return known, false }
	box = new(Code_Box)
	_ = virtual.arena_init_growing(&box.arena, 16 * 1024)
	box.seen = ui.frame
	e.code[id] = box
	return box, true
}

// A line too long for the box goes on under its own start, two letters further in.
@(private = "file")
code_lay_out :: proc(box: ^Code_Box, width: f32) {
	box.width = width
	box.lines = make([dynamic]Code_Line, virtual.arena_allocator(&box.arena))
	letter := text_width("0", CODE)
	text := box.text.text
	start := 0
	for start <= len(text) {
		end := start
		for end < len(text) && text[end] != '\n' do end += 1
		spaces := 0
		for start + spaces < end && text[start + spaces] == ' ' do spaces += 1
		hang := f32(min(spaces, 60) + 2) * letter
		from, indent := start, f32(0)
		x: f32
		last_space := -1
		for i := start; i < end; {
			n := 1
			w := letter
			if text[i] >= 0x80 {
				for i + n < end && text[i + n] & 0xc0 == 0x80 do n += 1
				w = text_width(text[i:i + n], CODE)
			}
			if x + w > width - indent && i > from {
				// A space far back would leave most of the line empty.
				to := last_space - from > (i - from) / 2 ? last_space + 1 : i
				append(&box.lines, Code_Line{from, to, indent})
				from, indent, i, x, last_space = to, min(hang, width / 2), to, 0, -1
				continue
			}
			if text[i] == ' ' && i >= start + spaces do last_space = i
			x += w
			i += n
		}
		append(&box.lines, Code_Line{from, end, indent})
		start = end + 1
	}
}

code_view :: proc(id: Id, box: ^Code_Box, x, y, width: f32) -> (bottom: f32) {
	inner := width - 2 * NEAR
	if box.width != inner do code_lay_out(box, inner)
	content := f32(len(box.lines)) * CODE_LINE + 2 * NEAR
	r := Rect{x, y, width, min(content, CODE_TALLEST)}
	fill_round(r, CORNER, theme.surface)
	kept := gfx.now
	defer gfx.now = kept
	// With nothing more to show that way, the page scrolls instead.
	wheel := ui.wheel
	limit := max(0, content - r.h)
	is_over := rect_has(rect_common(r, kept.clip), ui.mouse.x, ui.mouse.y)
	passes_on := !is_over || limit == 0 || wheel > 0 && box.scroll.target <= 0 || wheel < 0 && box.scroll.target >= limit
	if passes_on do ui.wheel = 0
	scroll_begin(&box.scroll, r, content)
	ui.wheel = passes_on ? wheel : 0
	if limit == 0 do gfx.now = kept
	first := clamp(int((box.scroll.at - NEAR) / CODE_LINE), 0, len(box.lines))
	names := box.text.names
	from_name := 0
	for i := first; i < len(box.lines); i += 1 {
		line := box.lines[i]
		top := y + NEAR + f32(i) * CODE_LINE - box.scroll.at
		if top > y + r.h do break
		if from_name == 0 do from_name = first_name(names, line.from)
		at := line.from
		cx := x + NEAR + line.indent
		// The names of things step back, so that they can be told from what they name.
		for k := from_name; at < line.to; {
			for k < len(names) && names[k].to <= at do k += 1
			from_name = k
			is_name := k < len(names) && names[k].from <= at
			to := is_name ? min(names[k].to, line.to) : k < len(names) ? min(names[k].from, line.to) : line.to
			cx += text_draw(box.text.text[at:to], cx, top + CODE_LINE / 2.0, CODE, is_name ? theme.muted : theme.text)
			at = to
		}
	}
	return y + r.h
}

@(private = "file")
first_name :: proc(names: []Readable_Span, at: int) -> int {
	low, high := 0, len(names)
	for low < high {
		middle := (low + high) / 2
		if names[middle].to <= at do low = middle + 1
		else do high = middle
	}
	return low
}

// Something that was sent or received, with its name above it.
@(private = "file")
readable_view :: proc(e: ^Explorer, id: Id, box: ^Code_Box, title, note: string, x, y, width: f32) -> f32 {
	y := y
	title_w := text_draw(title, x, y + BODY_LINE / 2, NAME, theme.text)
	copy_w := text_width("Copy", NAME)
	if note != "" do text_draw(text_fit(note, SMALL, width - title_w - copy_w - 3 * NEAR), x + title_w + NEAR, y + BODY_LINE / 2 + 1, SMALL, theme.muted)
	if clicked, _ := text_button(id_of("copy body", "", int(id)), "Copy", x + width - copy_w, y + BODY_LINE / 2); clicked { copy_text(box.text.text); say(e, "Copied.") }
	y += BODY_LINE + NEAR
	return code_view(id, box, x, y, width)
}

@(private = "file")
body_note :: proc(t: ^Readable, kept, total: int) -> string {
	switch {
	case t.packing != "": return fmt.tprintf("Packed with %s, which Ice can’t open, so these are its bytes", t.packing)
	case t.kind == .Bytes: return fmt.tprintf("%s, so these are its bytes", t.title != "" ? t.title : "Not text")
	case kept < total: return fmt.tprintf("The first %s", words_bytes(u64(kept)))
	case t.is_cut: return "Only the beginning"
	}
	return ""
}

header_value :: proc(headers: []Header, name: string) -> string {
	for h in headers do if strings.equal_fold(h.name, name) do return h.value
	return ""
}

@(private = "file")
body_view :: proc(e: ^Explorer, title: string, body: []u8, total: int, headers: []Header, x, y, width: f32, n: u64) -> f32 {
	if total <= 0 do return y
	y := y + APART
	words := fmt.tprintf("%s %s", title, words_bytes(u64(total)))
	if len(body) == 0 { text_draw(words, x, y + BODY_LINE / 2, NAME, theme.text); return y + BODY_LINE }
	id := id_of(title, "", int(n) ~ len(body) << 40)
	box, is_new := code_box(e, id)
	if is_new do box.text = readable_make(body, header_value(headers, "content-type"), header_value(headers, "content-encoding"), virtual.arena_allocator(&box.arena))
	return readable_view(e, id, box, words, body_note(&box.text, len(body), total), x, y, width)
}

// ── Lists inside a stop ──

Cell :: struct { text: string, width: f32, style: Style, color: Color }

// One row that opens something: short columns, the words, and an amount on the right.
inside_row :: proc(id: Id, cells: []Cell, words: string, words_style: Style, last: string, last_color: Color, x, y, width: f32, cut := Cut.End, words_color: Color = {}) -> bool {
	if !row_is_in_sight(y, CONTROL) do return false
	t := touch(id, {x - NEAR, y, width + 2 * NEAR, CONTROL}, .Arrow, true)
	if t.hovered || t.pressed do fill_round({x - NEAR, y, width + 2 * NEAR, CONTROL}, CORNER, t.pressed ? theme.raised : theme.surface)
	at := x
	for c in cells {
		text_draw(text_fit(c.text, c.style, c.width), at, y + CONTROL / 2, c.style, c.color, true)
		at += c.width + NEAR
	}
	last_w := text_width(last, BODY, true)
	text_draw(text_fit(words, words_style, x + width - at - last_w - APART, cut), at, y + CONTROL / 2, words_style, words_color.a > 0 ? words_color : theme.text)
	text_draw(last, x + width - last_w, y + CONTROL / 2, BODY, last_color, true)
	return t.clicked
}

row_is_in_sight :: proc(y, h: f32) -> bool { return y + h > gfx.now.clip.y && y < gfx.now.clip.y + gfx.now.clip.h }

exchange_outcome :: proc(x: ^Exchange) -> string {
	if x.status == 0 do return "No answer yet"
	reason := strings.trim_space(fmt.tprintf("%d %s", x.status, x.reason))
	return x.took > 0 ? fmt.tprintf("%s, %s", reason, words_short_duration(x.took)) : reason
}

// Requests when Ice can read them, packets when they were recorded.
talk_view :: proc(e: ^Explorer, p: ^Page, f: ^Flow, x, y, width: f32) -> f32 {
	y := y + APART
	if len(f.exchanges) > 0 {
		text_draw(words_count(len(f.exchanges), "request"), x, y + BODY_LINE / 2, NAME, theme.text, true)
		y += BODY_LINE + TIGHT
		for &exchange in f.exchanges {
			color := exchange.status >= 400 ? theme.danger : theme.muted
			if inside_row(id_of("request", "", int(exchange.id)), {{exchange.method, CELL, BODY, theme.muted}}, exchange.path, BODY, exchange_outcome(&exchange), color, x, y, width, .Middle) {
				inside_open(p, exchange.id, 0)
				return y
			}
			y += CONTROL
		}
	} else if words := encryption_words(e.control, p.trace, f); words != "" {
		y = paragraph(words, x, y, min(MEASURE, width), BODY, theme.muted)
	}
	return packets_inside_view(e, p, f, x, y, width)
}

inside_open :: proc(p: ^Page, exchange, packet: u64) {
	p.exchange, p.packet, p.scroll, p.shows_headers, p.layer = exchange, packet, {}, false, -1
	p.stop_step, p.stop_count = 0, p.stop_count + 1
	ui.again = true
}

is_secured_only :: proc(t: ^Trace) -> bool {
	for s in t.story.stops do if s.kind == .Secured do return s.label == "Secured"
	return false
}

@(private = "file")
encryption_words :: proc(c: ^Control, t: ^Trace, f: ^Flow) -> string {
	if !is_secured_only(t) do return ""
	is_on := is_reading(c, f)
	switch {
	case !can(c, .Read) && is_out_of_reach(c, .Read): return "What was said is encrypted."
	case f.transport == .UDP && f.remote_port != 443: return "What was said is encrypted over UDP, and Ice can’t read that."
	case f.transport == .UDP && READS_HERE: return "What was said is encrypted over HTTP/3, and Ice can’t read that."
	case f.transport == .UDP && is_on && c.prefs.reading.turns_http3:
		return fmt.tprintf("What was said is encrypted over HTTP/3. New connections %s switch to HTTP/2 so Ice can read them.", what_is_read(c, f))
	case f.transport == .UDP: return "What was said is encrypted over HTTP/3. Turn on “Read HTTP/3 as HTTP/2” under Reading in Settings to read new ones."
	case is_on: return fmt.tprintf("Ice reads new connections %s, but it didn’t read this one.", what_is_read(c, f))
	}
	return fmt.tprintf("What was said is encrypted. Ice can read new connections from %s if you allow it.", t.story.app.name)
}

// ── One request and its answer ──

facts_view :: proc(facts: []Fact, x, y, width, label_width: f32, style := BODY) -> f32 {
	y := y
	for fact, i in facts {
		if i > 0 do y += NEAR
		text_draw(text_fit(fact.label, style, label_width), x, y + BODY_LINE / 2, style, theme.muted)
		y = paragraph(fact.value, x + label_width + APART, y, width - label_width - APART, style, theme.text)
	}
	return y
}

title_view :: proc(text: string, x, y, width: f32) -> f32 {
	y := y
	for line, i in text_wrap(text, TITLE, width) {
		if i > 0 do y += TITLE_LEADING
		text_draw(line, x, y + TITLE_LINE / 2.0, TITLE, theme.text)
		y += TITLE_LINE
	}
	return y
}

exchange_of :: proc(f: ^Flow, id: u64) -> ^Exchange {
	if f != nil do for &x in f.exchanges do if x.id == id do return &x
	return nil
}

exchange_view :: proc(e: ^Explorer, p: ^Page, exchange: ^Exchange, x, y, width: f32) -> f32 {
	path, query := exchange.path, ""
	if at := strings.index_byte(path, '?'); at >= 0 do path, query = path[:at], path[at + 1:]
	y := title_view(fmt.tprintf("%s %s", exchange.method, path == "" ? "/" : path), x, y, width)
	y += APART
	facts := make([dynamic]Fact, context.temp_allocator)
	if exchange.host != "" do append(&facts, Fact{"To", exchange.host})
	append(&facts, Fact{"Answer", exchange.status == 0 ? "None yet" : strings.trim_space(fmt.tprintf("%d %s", exchange.status, exchange.reason))})
	if exchange.took > 0 do append(&facts, Fact{"Took", words_duration(exchange.took)})
	append(&facts, Fact{"At", words_moment(exchange.at, explorer_now(e))})
	y = facts_view(facts[:], x, y, width, 132)
	y += APART

	clicked, r := quiet_button(id_of("curl"), "Copy as cURL", x, y)
	if clicked { copy_text(exchange_curl(exchange, context.temp_allocator)); say(e, "Copied.") }
	if clicked, _ := quiet_button(id_of("har"), "Save as HAR…", r.x + r.w + NEAR, y); clicked do file_save("request.har", transmute([]u8)export_har((cast([^]Exchange)exchange)[:1], VERSION, context.temp_allocator))
	y += CONTROL

	if query != "" {
		y += APART
		id := id_of("query", "", int(exchange.id))
		box, is_new := code_box(e, id)
		if is_new do box.text = readable_query(query, virtual.arena_allocator(&box.arena))
		y = readable_view(e, id, box, "Sent in the address", "", x, y, width)
	}
	y = body_view(e, "Sent", exchange.request_body, exchange.request_size, exchange.request_headers, x, y, width, exchange.id)
	y = body_view(e, "Received", exchange.answer_body, exchange.answer_size, exchange.answer_headers, x, y, width, exchange.id)
	if len(exchange.frames) > 0 do y = messages_view(e, exchange, x, y + APART, width)

	if len(exchange.request_headers) + len(exchange.answer_headers) == 0 do return y
	y += APART
	if clicked, _ := text_button(id_of("headers"), p.shows_headers ? "Hide headers" : "Show headers", x, y + BODY_LINE / 2); clicked do p.shows_headers = !p.shows_headers
	y += BODY_LINE
	if !p.shows_headers do return y
	for headers, i in ([2][]Header{exchange.request_headers, exchange.answer_headers}) {
		if len(headers) == 0 do continue
		y += APART
		text_draw(i == 0 ? "Request headers" : "Response headers", x, y + BODY_LINE / 2, NAME, theme.text)
		y += BODY_LINE + NEAR
		list := make([]Fact, len(headers), context.temp_allocator)
		for h, k in headers do list[k] = {h.name, h.value}
		y = facts_view(list, x, y, width, 200, CODE)
	}
	return y
}

// The messages of an open line. One opens in place, because the next one often answers it.
@(private = "file")
messages_view :: proc(e: ^Explorer, exchange: ^Exchange, x, y, width: f32) -> f32 {
	y := y
	text_draw(words_count(len(exchange.frames), "message"), x, y + BODY_LINE / 2, NAME, theme.text, true)
	y += BODY_LINE + TIGHT
	for frame, i in exchange.frames {
		id := id_of("message", "", int(exchange.id) ~ i << 48)
		box_id := id_of("message body", "", int(id))
		is_open := box_id in e.code
		words, style := frame.kind, BODY
		switch frame.kind {
		case "text": words, style = is_open ? "" : text_first_line(frame.preview), CODE
		case "binary": words = "Not text"
		case: words = words_capital(frame.kind)
		}
		if inside_row(id, {{frame.is_outbound ? "Sent" : "Received", CELL, BODY, theme.muted}}, words, style, words_bytes(u64(frame.size)), theme.muted, x, y, width) {
			if is_open { box := e.code[box_id]; virtual.arena_destroy(&box.arena); free(box); delete_key(&e.code, box_id) }
			else {
				box, _ := code_box(e, box_id)
				box.text = readable_make(transmute([]u8)frame.preview, "", "", virtual.arena_allocator(&box.arena))
			}
			ui.again = true
			return y
		}
		y += CONTROL
		if box, ok := e.code[box_id]; ok {
			box.seen = ui.frame
			y = code_view(box_id, box, x, y + TIGHT, width) + NEAR
		}
	}
	return y
}

@(private = "file")
text_first_line :: proc(s: string) -> string {
	end := strings.index_byte(s, '\n')
	return end < 0 ? s : s[:end]
}
