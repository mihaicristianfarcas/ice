package ice

import "core:fmt"
import "core:strings"

// What the window shows, built from nothing in every frame. Sizes, words and motion are those of the views in Ice/Views.

view_all :: proc(e: ^Explorer) {
	explorer_refresh(e)
	width := max(480, gfx.size.x - 2 * MARGIN)
	depth := len(e.pages)

	is_here := e.screen == .Explorer && !e.control.setup.is_shown
	away := fade(id_of("explorer"), is_here, ENTER, FAST, AFTER)
	kept := gfx.now
	gfx.now.alpha *= away
	// What steps aside can’t be clicked any more, and neither does it take the wheel.
	if !is_here do ui.layer = -1
	list_view(e, &e.home, e.board, 0, {}, width)
	header_view(e, depth == 0, width)
	// Of an older pair there is one line at most, and the page's own heading says the same.
	for p in e.landing do if !p.is_trace && p.scope.kind != .Pair do list_view(e, &p.list, p.board, -p.n, p.scope, width)
	for p, i in e.pages do if !p.is_trace && p.scope.kind != .Pair do list_view(e, &p.list, p.board, i + 1, p.scope, width)
	#reverse for p, i in e.landing do if page_view(e, p, false, width) {
		page_free(p)
		ordered_remove(&e.landing, i)
	}
	for i := 0; i < len(e.pages); i += 1 do page_view(e, e.pages[i], true, width)
	notice_view(e, len(e.pages) == 0)
	gfx.now, ui.layer = kept, 0
	setup_view(e, width)
	settings_view(e, width)
	packets_view(e, width)
	back_view(e, len(e.pages) > 0 && is_here || e.screen != .Explorer)
	receipt_view(e)
	question_view(e)
	sheets_view(e)
	menu_view()
	code_boxes_free(e, true)
}

// ── Lists ──

// Lists step aside when one of their lines opens, and are back where they were when it closes.
@(private = "file")
list_alpha :: proc(list: ^List, is_current: bool) -> f32 {
	return fade(id_of("list", "", int(uintptr(list))), is_current, ENTER, FAST, AFTER, 0)
}

@(private = "file")
is_away :: proc(e: ^Explorer, level: int, id: string) -> bool {
	if ui.less_motion do return false
	for p in e.pages do if p.level == level && p.has_line && p.line.id == id do return true
	for p in e.landing do if p.level == level && p.has_line && p.line.id == id do return true
	return false
}

// `level` is below zero for a list whose page is closing.
@(private = "file")
list_view :: proc(e: ^Explorer, list: ^List, board: ^Board, level: int, scope: Scope, width: f32) {
	is_current := level == len(e.pages)
	alpha := list_alpha(list, is_current)
	if board == nil || alpha <= 0 do return
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= alpha
	defer list.is_new = false

	view := Rect{0, LIST_TOP, gfx.size.x, gfx.size.y - LIST_TOP}
	if len(board.lines) == 0 {
		if is_current do text_draw(empty_words(e, level), MARGIN, LIST_TOP + APART + BODY_LINE / 2, BODY, theme.muted)
		return
	}
	scroll_begin(&list.scroll, view, NEAR + f32(len(board.lines)) * ROW + FOOTER)
	for &line, i in board.lines {
		row := id_of("row", line.id, abs(level))
		y := LIST_TOP + NEAR + slide(row, f32(i), list.is_new) * ROW - list.scroll.at
		if y > gfx.size.y || y + ROW < LIST_TOP do continue
		place := Rect{MARGIN - NEAR, y, width + 2 * NEAR, ROW}
		is_away := is_away(e, level, line.id)
		t: Touch
		if is_current do t = touch(row, place, .Arrow, true)
		if t.clicked { open_line(e, i, ui.shows_focus); return }
		if is_away do continue
		gfx.now.alpha = kept.alpha * alpha * fade(id_of("new row", line.id, abs(level)), true, ENTER, FAST, 0, list.is_new ? 1 : 0)
		if is_current && list.selection == line.id || t.pressed do fill_round(place, CORNER, theme.raised)
		else if t.hovered do fill_round(place, CORNER, theme.surface)
		line_name(&line, scope, MARGIN, y + ROW / 2, row)
		trail(e, row, line.bars[:], board.axis, MARGIN + NAME_WIDTH + NEAR, y + ROW / 2, width - NAME_WIDTH - HOST_WIDTH - 2 * NEAR)
		line_host(&line, scope, MARGIN + width, y + ROW / 2, row)
	}
}

@(private = "file")
empty_words :: proc(e: ^Explorer, level: int) -> string {
	span := e.mark != "" ? fmt.tprintf("since %s", e.mark) : fmt.tprintf("in the %s", strings.to_lower(SPAN_LABEL[e.span], context.temp_allocator))
	switch {
	case level != 0: return fmt.tprintf("Nothing here %s.", span)
	case is_searching(e): return fmt.tprintf("Nothing %s matches “%s”.", span, field_text(&e.search))
	case e.filter == .To_Look_At: return fmt.tprintf("Nothing to look at %s.", span)
	case e.filter == .New: return fmt.tprintf("Nothing new %s.", span)
	}
	return fmt.tprintf("Nothing has gone online %s.", span)
}

app_mark :: proc(app: App_Party, x, y: f32, size: f32 = ICON) {
	if app.id == SYSTEM_ID {
		when ODIN_OS == .Darwin {
			glyph := "\uf8ff"
			w := text_width(glyph, {.Regular, 19})
			text_draw(glyph, x + (size - w) / 2, y, {.Regular, 19}, theme.muted)
		} else {
			mark(.System, {x, y - size / 2, size, size}, theme.muted)
		}
	} else {
		app_icon(app.icon, x, y - size / 2, size)
	}
}

// Inside an app every line starts there, so the start says how much instead of who, once more.
@(private = "file")
name_is_amount :: proc(scope: Scope) -> bool { return scope.kind == .App }

@(private = "file")
flag_color :: proc(_: Flag) -> Color { return theme.attention }

// A name in the middle of its row. It moves up when there is a detail to put under it.
@(private = "file")
line_name :: proc(line: ^Line, scope: Scope, x, y: f32, id: Id) {
	flag, has := line.flag.?
	rise := slide(id_of("name", "", int(id)), has ? NAME_RISE : 0)
	left := x + ICON + NEAR
	room := f32(NAME_WIDTH - ICON - NEAR)
	if name_is_amount(scope) {
		text_draw(words_bytes(line.bytes), left, y - rise, BODY, theme.muted, true)
	} else {
		app_mark(line.app, x, y)
		text_draw(text_fit(line.app.name, NAME, room), left, y - rise, NAME, theme.text)
	}
	if has do text_draw(text_fit(words_reason(flag), SMALL, room), left, y + DETAIL_DROP, SMALL, with_alpha(flag_color(flag), fade(id_of("flag", "", int(id)), true, ENTER, FAST, 0, 0)))
}

// Inside a site the end is the same everywhere, so it says how much, unless it is a part of the site with its own name.
@(private = "file")
host_is_amount :: proc(line: ^Line, scope: Scope) -> bool { return scope.kind == .Site && line.host == line.site.name }

@(private = "file")
host_detail :: proc(line: ^Line) -> (text: string, color: Color) {
	switch {
	case line.blocked > 0: return line.blocked < line.connections ? "Some blocked" : "Blocked", theme.danger
	case line.id == SYSTEM_ID: return words_count(line.others, "service"), theme.muted
	case line.others > 0: return fmt.tprintf("and %s more", words_number(line.others)), theme.muted
	}
	return "", {}
}

right_text :: proc(text: string, right, y: f32, style: Style, c: Color, is_tabular := false) {
	text_draw(text, right - text_width(text, style, is_tabular), y, style, c, is_tabular)
}

@(private = "file")
line_host :: proc(line: ^Line, scope: Scope, right, y: f32, id: Id) {
	detail, color := host_detail(line)
	rise := slide(id_of("host", "", int(id)), detail != "" ? NAME_RISE : 0)
	if host_is_amount(line, scope) do right_text(words_bytes(line.bytes), right, y - rise, BODY, theme.muted, true)
	else do right_text(text_fit(line.host, BODY, HOST_WIDTH, .Middle), right, y - rise, BODY, theme.text)
	if detail != "" do right_text(detail, right, y + DETAIL_DROP, SMALL, color, true)
}

// ── The words above the list ──

@(private = "file")
header_view :: proc(e: ^Explorer, is_shown: bool, width: f32) {
	alpha := fade(id_of("header"), is_shown, ENTER, FAST, AFTER)
	if alpha <= 0 || e.board == nil do return
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= alpha
	y: f32 = HEAD_TOP + HEADING / 2
	y_small := y + 0.3636 * (TITLE.size - BODY.size)
	right := MARGIN + width
	is_searching := e.is_searching || field_text(&e.search) != ""

	if is_searching {
		clear_w := text_width("Clear", NAME)
		if clicked, _ := text_button(id_of("clear"), "Clear", right - clear_w, y_small); clicked { search_clear(e); return }
		matches := field_text(&e.search) == "" ? "" : words_count(len(e.board.lines), "match", "matches")
		matches_w := text_width(matches, BODY, true)
		text_draw(matches, right - clear_w - APART - matches_w, y_small, BODY, theme.muted, true)
		field_view(id_of("field"), &e.search, {MARGIN, HEAD_TOP, width - clear_w - matches_w - 2 * APART, HEADING}, TITLE, "An app, a site or an address", true)
		return
	}
	more := id_of("more")
	if choice := menu_choice(more); choice > 0 { more_do(e, More(choice)); return }
	more_w := text_width("More", NAME)
	if clicked, r := text_button(more, "More", right - more_w, y_small); clicked {
		menu_open(more, r, true)
		for m in More do if m != .None do menu_add(m == .Pause && e.store.is_paused ? "Resume" : MORE_LABEL[m], int(m))
		menu_ready()
	}
	right -= more_w + APART
	spans := id_of("span")
	label := span_label(e)
	span_w := text_width(label, NAME)
	if choice := menu_choice(spans); choice > 0 { span_do(e, choice, {right - text_width(label, NAME), y_small - BODY_LINE / 2, text_width(label, NAME), BODY_LINE}); return }
	clicked, r := text_button(spans, label, right - span_w, y_small)
	if clicked {
		menu_open(spans, r, true)
		for s in Span do menu_add(SPAN_LABEL[s], int(s) + 1, s == e.span && e.mark == "")
		for m, i in e.marks do menu_add(fmt.tprintf("New since %s", m.name), SPAN_MARKS + i, m.name == e.mark)
		menu_add("Mark this moment", SPAN_MARK)
		if len(e.marks) > 0 do menu_add("Forget a mark…", SPAN_FORGET)
		menu_ready()
	}
	search_w := text_width("Search", NAME)
	if clicked, _ := text_button(id_of("search"), "Search", right - span_w - APART - search_w, y_small); clicked {
		e.is_searching = true
		ui.shows_focus = false
	}

	x: f32 = MARGIN
	word :: proc(e: ^Explorer, x: ^f32, y: f32, text: string, filter: Filter) {
		id := id_of("filter", "", int(filter))
		kept := gfx.now
		gfx.now.alpha *= fade(id_of("filter shown", "", int(filter)), true, ENTER, FAST, 0, 0)
		clicked, r := text_button(id, text, x^, y, TITLE, e.filter == filter, true)
		gfx.now = kept
		x^ += r.w + APART
		if clicked do show_filter(e, filter)
	}
	b := e.board
	apps := words_count(b.total, "app")
	word(e, &x, y, e.span == .Now && e.mark == "" ? fmt.tprintf("%s online", apps) : apps, .All)
	if b.flagged > 0 || e.filter == .To_Look_At do word(e, &x, y, fmt.tprintf("%d to look at", b.flagged), .To_Look_At)
	if b.new > 0 || e.filter == .New do word(e, &x, y, fmt.tprintf("%s new", words_number(b.new)), .New)
}

// What the Swift app keeps in the menu bar, which most desktops don't have.
@(private = "file")
More :: enum { None, Packets, Settings, Pause, Save_JSON, Save_CSV, Save_Report }
@(private = "file")
MORE_LABEL := [More]string {
	.None = "", .Packets = "Packets", .Settings = "Settings", .Pause = "Pause",
	.Save_JSON = "Save these as JSON…", .Save_CSV = "Save these as CSV…", .Save_Report = "Save a report of what Ice noticed…",
}

@(private = "file")
more_do :: proc(e: ^Explorer, what: More) {
	shown: []^Flow
	if what >= .Save_JSON {
		shown = flows_shown(e)
		if len(shown) == 0 { say(e, "There are no connections here to save."); return }
		for f in shown do record_fill(&app.record, e.store, f)
	}
	switch what {
	case .None:
	case .Packets: packets_show(e)
	case .Settings: settings_show(e, e.settings.tab)
	case .Pause: pause(e, !e.store.is_paused)
	case .Save_JSON: file_save("connections.json", transmute([]u8)export_flows_json(shown, context.temp_allocator))
	case .Save_CSV: file_save("connections.csv", transmute([]u8)export_flows_csv(shown, context.temp_allocator))
	case .Save_Report: file_save("report.md", transmute([]u8)export_findings_markdown(shown, explorer_now(e), context.temp_allocator))
	}
}

@(private = "file")
SPAN_MARK, SPAN_FORGET, SPAN_MARKS, SPAN_FORGETS :: 10, 11, 100, 200

@(private = "file")
span_do :: proc(e: ^Explorer, choice: int, anchor: Rect) {
	switch {
	case choice >= SPAN_FORGETS: if i := choice - SPAN_FORGETS; i < len(e.marks) do mark_forget(e, e.marks[i].name)
	case choice >= SPAN_MARKS: if i := choice - SPAN_MARKS; i < len(e.marks) do show_mark(e, e.marks[i].name)
	case choice == SPAN_FORGET:
		menu_open(id_of("span"), anchor, true)
		menu_add("Forget")
		for m, i in e.marks do menu_add(m.name, SPAN_FORGETS + i)
		menu_ready()
	case choice == SPAN_MARK: mark_make(e)
	case choice <= len(Span): show_span(e, Span(choice - 1))
	}
}

@(private = "file")
span_label :: proc(e: ^Explorer) -> string {
	if e.mark != "" do return fmt.tprintf("Since %s", e.mark)
	if e.span == .Now || !e.board.is_short || len(e.board.lines) == 0 do return SPAN_LABEL[e.span]
	return fmt.tprintf("Since %s", words_start(e.board.start, explorer_now(e)))
}

@(private = "file")
back_view :: proc(e: ^Explorer, is_shown: bool) {
	alpha := fade(id_of("back shown"), is_shown)
	if alpha <= 0 do return
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= alpha
	r := Rect{(MARGIN - HEADING) / 2, HEAD_TOP, HEADING, HEADING}
	id := id_of("back")
	t: Touch
	if is_shown do t = touch(id, r, .Arrow, true)
	mark(.Chevron, {r.x + 8, r.y + 8, 16, 16}, mix_color(theme.muted, theme.text, fade(id, t.hovered)))
	if !t.clicked do return
	if packets_back(e) do return
	if e.screen != .Explorer { e.screen = .Explorer; ui.again = true }
	else do close_page(e)
}

// ── Pages ──

// True when a page that was closed has arrived in its list.
@(private = "file")
page_view :: proc(e: ^Explorer, p: ^Page, is_open: bool, width: f32) -> (is_gone: bool) {
	travels := p.has_line && !ui.less_motion
	if spring_step(&p.way, ui.dt, p.pace) do moving()
	if !travels do p.way = is_open ? {1, 0, 1} : p.way
	shown := fade(id_of("page", "", p.n), is_open, ENTER, FAST, AFTER, travels ? 1 : 0)
	if !is_open && (travels ? p.way.value == 0 : shown == 0) do return true

	kept := gfx.now
	defer gfx.now = kept
	if !travels do gfx.now.alpha *= shown
	// Another line was opened while this one was on its way home: it fades with its list.
	if !is_open && len(e.pages) != p.level {
		list := p.level == 0 ? &e.home : p.level <= len(e.pages) && !e.pages[p.level - 1].is_trace ? &e.pages[p.level - 1].list : nil
		if list != nil do gfx.now.alpha *= list_alpha(list, false)
	}
	openness := travels ? p.way.value : 1
	if p.is_trace do trace_view(e, p, is_open, openness, width)
	else do scope_view(e, p, is_open, openness, width)
	return false
}

// Lies over a line on its way back to its list. Pressed, the line turns around.
@(private = "file")
turn_around :: proc(e: ^Explorer, p: ^Page, r: Rect) {
	if len(e.pages) != p.level do return
	if !touch(id_of("turn", "", p.n), r, .Arrow, false, true).clicked do return
	for other, i in e.landing do if other == p {
		ordered_remove(&e.landing, i)
		append(&e.pages, p)
		p.way.target = 1
		explorer_refresh(e, true)
		return
	}
}

// What a line stands on while it travels: the page itself, so that it never runs across the names of rows it passes, and
// the highlight, which leaves the list and comes home with it.
@(private = "file")
ground :: proc(r: Rect, highlight: f32) {
	fill(r, theme.page)
	if highlight > 0 do fill_round(r, CORNER, with_alpha(theme.raised, highlight))
}

@(private = "file")
scope_view :: proc(e: ^Explorer, p: ^Page, is_open: bool, openness, width: f32) {
	is_covered := is_open && current_page(e) != p
	gfx.now.alpha *= fade(id_of("covered", "", p.n), !is_covered, ENTER, FAST, AFTER)
	if p.board == nil || gfx.now.alpha <= 0 do return
	top := mix(p.top, HEAD_TOP - (ROW - HEADING) / 2, openness)
	y := top + ROW / 2
	r := Rect{MARGIN - NEAR, top, width + 2 * NEAR, ROW}
	ground(r, p.was_selected && p.has_line ? 1 - ramp(openness, 0, 0.6) : 0)

	own, row := ramp(openness, 0.45, 0.95), 1 - ramp(openness, 0, 0.4)
	kept := gfx.now
	x: f32 = MARGIN
	app_mark_or_globe(p, x, y)
	text_draw(text_fit(p.title, NAME, NAME_WIDTH - ICON - NEAR, .Middle), x + ICON + NEAR, y, NAME, theme.text)
	b := p.board
	trail(e, id_of("whole", "", p.n), b.bars[:], b.axis, x + NAME_WIDTH + NEAR, y, width - NAME_WIDTH - HOST_WIDTH - 2 * NEAR)
	if p.has_line {
		gfx.now.alpha = kept.alpha * row
		line_host(&p.line, p.origin, x + width, y, id_of("page host", "", p.n))
	}
	gfx.now.alpha = kept.alpha * (p.has_line ? own : 1)
	things: string
	switch p.scope.kind {
	case .Site: things = words_count(b.apps, "app")
	case .System: things = words_count(b.apps, "service")
	case .All, .App: things = words_count(b.sites, "site")
	case .Pair: things = words_count(b.connections, strings.has_suffix(p.scope.id, LOOKUPS_SITE.id) ? "lookup" : "connection")
	}
	if p.scope.kind == .Pair && is_open && len(b.lines) > 0 {
		gfx.now.alpha = kept.alpha * ramp(openness, 0.6, 1)
		measure := min(width, 640)
		under := paragraph(older_sentence(&b.lines[0], explorer_now(e)), x, LIST_TOP, measure, TITLE, theme.text)
		paragraph("Ice keeps the latest 25,000 connections. Of anything older it only has totals by the hour.", x, under + APART, measure, BODY, theme.muted)
		gfx.now.alpha = kept.alpha * (p.has_line ? own : 1)
	}
	right_text(fmt.tprintf("%s, %s", things, words_bytes(b.bytes)), x + width, y, BODY, theme.muted, true)
	gfx.now = kept
	if !is_open do turn_around(e, p, r)
}

@(private = "file")
app_mark_or_globe :: proc(p: ^Page, x, y: f32) {
	if p.scope.kind == .Site do mark(.Globe, {x, y - ICON / 2, ICON, ICON}, theme.muted)
	else do app_mark(p.app, x, y)
}

// ── One connection ──

@(private = "file")
Places :: struct {
	x:                    [Stop_Kind]f32,
	talk_start, talk_end: f32,
	talks:                bool,
}

// Stops share the line evenly, except that talking gets the room its bars need.
@(private = "file")
stop_places :: proc(stops: []Stop, width: f32) -> (p: Places) {
	marks := 0
	for s in stops do if s.kind == .Talked do p.talks = true
	else do marks += 1
	before := marks - 1
	edge := p.talks ? width * (1 - TALK_SHARE) : width
	i := 0
	for s in stops {
		if s.kind == .Talked do continue
		switch {
		case !p.talks: p.x[s.kind] = width * f32(i) / f32(max(1, marks - 1))
		case i == before: p.x[s.kind] = width
		case: p.x[s.kind] = before == 1 ? 0 : edge * f32(i) / f32(before - 1)
		}
		i += 1
	}
	if p.talks {
		p.talk_start, p.talk_end = before == 1 ? 0 : edge, width
		p.x[.Talked] = (p.talk_start + p.talk_end) / 2
	}
	return
}

@(private = "file")
tone_color :: proc(t: Tone, plain: Color) -> Color { return t == .Danger ? theme.danger : t == .Attention ? theme.attention : plain }

TALK_REACH :: 19
TALK_HEIGHT :: 56

// The same line that was clicked, on its way to being the whole story of one connection. `openness` runs from 0, where it
// matches the row it grew out of, to 1, where the ends sit above the line and the stops stand along it. Everything follows
// from that one number, so the motion can turn around anywhere.
@(private = "file")
trace_view :: proc(e: ^Explorer, p: ^Page, is_open: bool, openness, width: f32) {
	t := p.trace
	story := &t.story
	page_alpha := gfx.now
	defer gfx.now = page_alpha
	top := mix(p.top, HEAD_TOP, openness)

	content := fade(id_of("content", "", p.n), is_open, ENTER, FAST, AFTER, 0)
	if content > 0 {
		gfx.now.alpha *= content
		inside_view(e, p, is_open, top - HEAD_TOP, width)
		gfx.now = page_alpha
		if t.flow_id == p.trace.flow_id && current_page(e) == p || !is_open {
			gfx.now.alpha *= content
			footer_view(e, p, is_open, width)
			gfx.now = page_alpha
		}
		if is_open && current_page(e) != p do return
		t = p.trace
		story = &t.story
	}

	places := stop_places(story.stops, width)
	line_y := top + mix(ROW / 2, TRACE_LINE, openness)
	name_y := top + mix(ROW / 2, HEADING / 2, openness)
	height := mix(ROW, TRACE_HEIGHT, openness)
	row_share, own_share := 1 - ramp(openness, 0, 0.4), ramp(openness, 0.4, 0.8)
	x: f32 = MARGIN
	if openness < 1 do ground({x - NEAR, top, width + 2 * NEAR, height}, p.was_selected ? row_share : 0)

	// The line, and what moved over it: the row's own bars on their way out, and those of the connection on their way in.
	row_start, row_end := f32(NAME_WIDTH + NEAR), width - HOST_WIDTH - NEAR
	thickness := mix(HAIRLINE, THICKNESS, openness)
	line_from, line_to := x + mix(row_start, 0, openness), x + mix(row_end, width, openness)
	fill({line_from, line_y - thickness / 2, line_to - line_from, thickness}, theme.faint)
	if p.has_line && openness < 0.35 {
		gfx.now.alpha = page_alpha.alpha * (1 - ramp(openness, 0, 0.35))
		bars_draw(e, id_of("row bars", "", p.n), p.line.bars[:], {1, 1}, {x + row_start, line_y - 20, row_end - row_start, 40}, 17, theme.text)
		gfx.now = page_alpha
	}
	if places.talks {
		grown := ramp(openness, 0.45, 1)
		gfx.now.alpha = page_alpha.alpha * grown
		color := is_open && p.stop == .Talked ? theme.accent : theme.text
		bars_draw(e, id_of("talk", "", int(t.flow_id)), t.bars[:], t.axis, {x + places.talk_start + APART, line_y - TALK_HEIGHT / 2, places.talk_end - places.talk_start - 2 * APART, TALK_HEIGHT}, TALK_REACH * grown, color)
		gfx.now = page_alpha
	}

	// The ends are doors.
	is_amount := p.has_line && name_is_amount(p.origin)
	half := width / 2 - NEAR
	{
		gfx.now.alpha = page_alpha.alpha * (is_amount ? own_share : 1)
		door: Touch
		name := text_fit(story.app.name, NAME, mix(NAME_WIDTH, half, openness) - ICON - NEAR)
		if is_open do door = touch(id_of("app door"), {x, name_y - HEADING / 2, ICON + NEAR + text_width(name, NAME), HEADING}, .Link, true)
		app_mark(story.app, x, name_y)
		flag, has := p.line.flag.?
		has &&= p.has_line
		text_draw(name, x + ICON + NEAR, name_y - (has ? NAME_RISE * row_share : 0), NAME, door.hovered ? theme.accent : theme.text)
		if has do text_draw(words_reason(flag), x + ICON + NEAR, name_y + DETAIL_DROP, SMALL, with_alpha(flag_color(flag), row_share))
		gfx.now = page_alpha
		if is_amount {
			gfx.now.alpha = page_alpha.alpha * row_share
			line_name(&p.line, p.origin, x, name_y, id_of("page name", "", p.n))
			gfx.now = page_alpha
		}
		if door.clicked { enter(e, {.App, story.app.id}, story.app.name, story.app); return }
	}
	{
		detail, _ := host_detail(&p.line)
		is_same := p.has_line && p.line.host == story.host && detail == "" && !host_is_amount(&p.line, p.origin)
		if p.has_line && !is_same {
			gfx.now.alpha = page_alpha.alpha * row_share
			line_host(&p.line, p.origin, x + width, name_y, id_of("page host", "", p.n))
			gfx.now = page_alpha
		}
		gfx.now.alpha = page_alpha.alpha * (is_same ? 1 : own_share)
		style := openness < 0.5 ? BODY : NAME
		host := text_fit(story.host, style, mix(HOST_WIDTH, half, openness), .Middle)
		w := text_width(host, style)
		door: Touch
		if is_open do door = touch(id_of("site door"), {x + width - w, name_y - HEADING / 2, w, HEADING}, .Link, true)
		text_draw(host, x + width - w, name_y, style, door.hovered ? theme.accent : theme.text)
		gfx.now = page_alpha
		if door.clicked { enter(e, {.Site, story.site.id}, story.site.name, {}); return }
	}

	// Stops arrive from left to right, the way the connection did.
	gap := width
	for a in story.stops do for b in story.stops do if a.kind != b.kind do gap = min(gap, max(1, abs(places.x[a.kind] - places.x[b.kind])))
	for s, i in story.stops {
		start := 0.35 + f32(i) * 0.06
		share := ramp(openness, start, start + 0.3)
		if share <= 0 do continue
		is_current := is_open && p.stop == s.kind
		at := places.x[s.kind]
		if s.kind != .Talked {
			grows := fade(id_of("mark", "", int(s.kind)), is_current)
			size := mix(MARK, CHOSEN_MARK, grows) * share
			middle := x + clamp(at, size / 2, width - size / 2)
			disc(middle, line_y, size + 2 * MARK_GAP, theme.page)
			disc(middle, line_y, size, is_current ? theme.accent : tone_color(s.tone, theme.text))
		}
		is_first, is_last := i == 0, i == len(story.stops) - 1
		// Never wider than the room between two stops, so no stop takes its neighbour's click.
		middle := min(STOP_WIDTH, gap)
		box := middle
		if s.kind == .Talked do box = places.talk_end - places.talk_start - STOP_WIDTH
		else if is_first || is_last do box = min(STOP_WIDTH, gap - middle / 2)
		box = max(SECTION, box)
		left := x + (is_first ? 0 : is_last ? width - box : at - box / 2)
		tch: Touch
		if is_open do tch = touch(id_of("stop", "", int(s.kind)), {left, line_y - CONTROL, box, CONTROL + TRACE_HEIGHT - TRACE_LINE}, .Link, true)
		gfx.now.alpha = page_alpha.alpha * share
		color := is_current || tch.hovered ? theme.text : tone_color(s.tone, theme.muted)
		for words, k in ([2]string{s.label, s.time}) {
			style := k == 0 ? NAME : SMALL
			w := text_width(words, style, true)
			tx := is_first ? left : is_last ? left + box - w : left + (box - w) / 2
			text_draw(words, tx, line_y + (k == 0 ? 30 : 49), style, k == 0 ? color : theme.muted, true)
		}
		gfx.now = page_alpha
		// Clicking the stop you are on goes back to the whole sentence.
		if tch.clicked { go_to_stop(p, is_current ? .None : s.kind); return }
	}
	if !is_open do turn_around(e, p, {x - NEAR, top, width + 2 * NEAR, height})
}

// One thing at a time: the sentence, or one stop.
@(private = "file")
inside_view :: proc(e: ^Explorer, p: ^Page, is_open: bool, drop, width: f32) {
	kept := gfx.now
	defer gfx.now = kept
	view := Rect{0, HEAD_TOP + TRACE_HEIGHT + drop, gfx.size.x, gfx.size.y - HEAD_TOP - TRACE_HEIGHT - FOOTER}
	content_height := &p.list.scroll.moved_at // how tall it was in the last frame. A trace has no list
	scroll_begin(&p.scroll, view, f32(content_height^))
	arrives := fade(id_of("inside", "", p.n * 10_000 + p.stop_count), true, ENTER, FAST, 0, p.stop_count == 0 ? 1 : 0)
	gfx.now.alpha *= arrives
	x := MARGIN + (ui.less_motion ? 0 : f32(p.stop_step) * NEAR * (1 - arrives))
	y := view.y + SECTION - p.scroll.at
	start := y
	stop: ^Stop
	for &s in p.trace.story.stops do if s.kind == p.stop do stop = &s
	column := min(COLUMN, width)
	f := store_flow(e.store, p.trace.flow_id)
	exchange := exchange_of(f, p.exchange)
	switch {
	case exchange != nil: y = exchange_view(e, p, exchange, x, y, column)
	case p.packet != 0 && f != nil: y = packet_inside_view(e, p, f, x, y, column)
	case stop == nil: y = sentence_view(p, x, y, column)
	case: y = stop_view(e, p, stop, x, y, column)
	}
	content_height^ = f64(y - start + 2 * SECTION)
}

@(private = "file")
Bit :: struct { text: string, stop: Stop_Kind, begins_word, may_break: bool }

// The whole connection in plain words. The bright parts lead to their stop on the line.
@(private = "file")
sentence_view :: proc(p: ^Page, x, y, width: f32) -> f32 {
	bits := make([dynamic]Bit, context.temp_allocator)
	begins := true
	before: string
	for phrase in p.trace.story.sentence {
		rest := phrase.text
		is_first := true
		for part in strings.split_iterator(&rest, " ") {
			if !is_first do begins = true
			is_first = false
			if part == "" do continue
			// "72 KB" is one word: a number never ends a line without what it counts.
			is_unit := begins && before != "" && before[len(before) - 1] >= '0' && before[len(before) - 1] <= '9' && (part[0] >= 'A' && part[0] <= 'Z' || part == "bytes")
			// A long host name may go on in the next line after a dot, a hyphen or a colon.
			from := 0
			if len(part) > 24 do for c, i in transmute([]u8)part do if (c == '.' || c == '-' || c == ':' || c == '/') && i + 1 < len(part) {
				append(&bits, Bit{part[from:i + 1], phrase.stop, begins && from == 0, from > 0 || begins})
				from = i + 1
			}
			append(&bits, Bit{part[from:], phrase.stop, begins && from == 0, (from > 0 || begins) && !is_unit})
			begins = false
			before = part
		}
		if strings.has_suffix(phrase.text, " ") do begins = true
	}
	space := text_width(" ", TITLE)
	cx, cy := x, y
	for i := 0; i < len(bits); {
		// Everything up to the next place where a line may end belongs together.
		end := i + 1
		for end < len(bits) && !bits[end].may_break do end += 1
		w: f32 = 0
		for b, k in bits[i:end] do w += text_width(b.text, TITLE, true) + (b.begins_word && k > 0 ? space : 0)
		lead := bits[i].begins_word && cx > x ? space : 0
		if cx > x && cx + lead + w > x + width {
			cx, cy = x, cy + TITLE_LINE + TITLE_LEADING
			lead = 0
		}
		cx += lead
		for b, k in bits[i:end] {
			if b.begins_word && k > 0 do cx += space
			color := theme.muted
			bw := text_width(b.text, TITLE, true)
			if b.stop != .None {
				id := id_of("phrase", "", int(b.stop))
				t := touch(id, {cx - (b.begins_word ? space / 2 : 0), cy - TITLE_LEADING / 2, bw + space / 2, TITLE_LINE + TITLE_LEADING}, .Link)
				color = t.hovered ? theme.accent : theme.text
				if t.clicked { go_to_stop(p, b.stop); return cy + TITLE_LINE }
			}
			text_draw(b.text, cx, cy + TITLE_LINE / 2.0, TITLE, color, true)
			cx += bw
		}
		i = end
	}
	return cy + TITLE_LINE
}

@(private = "file")
stop_view :: proc(e: ^Explorer, p: ^Page, stop: ^Stop, x, y, width: f32) -> f32 {
	y := y
	for line, i in text_wrap(stop.headline, TITLE, width) {
		if i > 0 do y += TITLE_LEADING
		text_draw(line, x, y + TITLE_LINE / 2.0, TITLE, theme.text)
		y += TITLE_LINE
	}
	app := p.trace.story.app
	f := store_flow(e.store, p.trace.flow_id)
	for flag in stop.flags {
		y += APART
		is_loud := f != nil && is_worth_a_look(flag, f)
		disc(x + MARK / 2, y + BODY_LINE / 2, MARK, is_loud ? theme.attention : theme.faint)
		left := x + MARK + NEAR
		text_draw(words_reason(flag), left, y + BODY_LINE / 2, NAME, theme.text)
		y += BODY_LINE + TIGHT
		y = paragraph(words_explanation(flag, app.name, f != nil ? finding_title(f, flag) : ""), left, y, min(MEASURE, width - MARK - NEAR), BODY, theme.muted)
		y += NEAR
		clicked, _ := text_button(id_of("fine", "", int(flag)), "This is fine", left, y + BODY_LINE / 2)
		y += BODY_LINE
		if clicked { mute(e, flag, app); return y }
	}
	if len(stop.facts) > 0 || p.shows_more do y += APART
	n := 0
	for list, k in ([2][]Fact{stop.facts, stop.details}) {
		if k == 1 && !p.shows_more do break
		for fact in list {
			if n > 0 do y += NEAR
			text_draw(fact.label, x, y + BODY_LINE / 2, BODY, theme.muted)
			is_code := fact.label == "Command" || fact.label == "Location" && strings.contains_any(fact.value, "/\\")
			y = paragraph(fact.value, x + 132 + APART, y, width - 132 - APART, is_code ? CODE : BODY, theme.text)
			n += 1
		}
	}
	if len(stop.details) > 0 {
		y += APART
		if clicked, _ := text_button(id_of("more", "", p.shows_more ? 1 : 0), p.shows_more ? "Less" : "More", x, y + BODY_LINE / 2); clicked do p.shows_more = !p.shows_more
		y += BODY_LINE
	}
	if f == nil do return y
	if stop.kind == .Started && f.program.sha256 != "" do y = watch_file_view(e, f.program, x, y, width)
	if stop.kind == .Talked do y = talk_view(e, p, f, x, y, width)
	return y
}

paragraph :: proc(text: string, x, y, width: f32, style: Style, c: Color) -> f32 {
	y := y
	height: f32 = style == TITLE ? TITLE_LINE : BODY_LINE
	for line in text_wrap(text, style, width) {
		text_draw(line, x, y + height / 2, style, c)
		y += height
	}
	return y
}

// What can be done with this connection, and the way to its neighbours.
@(private = "file")
footer_view :: proc(e: ^Explorer, p: ^Page, is_open: bool, width: f32) {
	t := p.trace
	y := gfx.size.y - FOOTER
	fill({0, y, gfx.size.x, FOOTER}, theme.page)
	y += (FOOTER - CONTROL) / 2
	if f := store_flow(e.store, t.flow_id); f != nil do connection_actions(e, p, f, MARGIN, y, is_open)
	if p.trace != t do return
	if len(t.siblings) < 2 do return
	right := MARGIN + width
	later_w, earlier_w := quiet_width("Later"), quiet_width("Earlier")
	count := fmt.tprintf("%s of %s", words_number(t.position + 1), words_number(len(t.siblings)))
	right_text(count, right - later_w - earlier_w - 2 * NEAR, y + CONTROL / 2, BODY, theme.muted, true)
	is_later, _ := quiet_button(id_of("later"), "Later", right - later_w, y, t.position < len(t.siblings) - 1)
	is_earlier, _ := quiet_button(id_of("earlier"), "Earlier", right - later_w - NEAR - earlier_w, y, t.position > 0)
	if is_open && is_later do step_connection(e, p, 1)
	if is_open && is_earlier do step_connection(e, p, -1)
}

// ── At the bottom ──

// One quiet line: what just happened, or the one thing about Ice itself that matters now.
@(private = "file")
notice_view :: proc(e: ^Explorer, is_home: bool) {
	kept := gfx.now
	defer gfx.now = kept
	s := standing_of(e)
	alpha := fade(id_of("standing", s.text), is_home && s.text != "", ENTER, FAST, 0, 0)
	if alpha <= 0 || s.text == "" do return
	gfx.now.alpha *= alpha
	y := gfx.size.y - FOOTER
	// The list goes on under it, so it needs a ground of its own.
	fill({0, y, gfx.size.x, FOOTER}, theme.page)
	w := text_draw(s.text, MARGIN, y + FOOTER / 2, BODY, theme.muted)
	if s.run == nil do return
	if clicked, _ := quiet_button(id_of("standing action", s.action), s.action, MARGIN + w + NEAR, y + (FOOTER - CONTROL) / 2); clicked && is_home do s.run(e)
}

@(private = "file")
receipt_view :: proc(e: ^Explorer) {
	kept := gfx.now
	defer gfx.now = kept
	r := &e.receipt
	if r.n == 0 do return
	is_there := ui.now < r.until
	shown := fade(id_of("receipt", "", r.n), is_there, ENTER, ENTER, 0, 0)
	if is_there do wake(r.until - ui.now)
	if shown <= 0 do return
	gfx.now.alpha *= shown
	text_w := text_width(r.text, BODY)
	undo_w := r.undo != nil ? APART + text_width("Undo", NAME) : 0
	box := Rect{MARGIN, gfx.size.y - 2 * FOOTER + 14, text_w + undo_w + 2 * NEAR, CONTROL + 2 * TIGHT}
	fill_round(box, CORNER, theme.raised)
	text_draw(r.text, box.x + NEAR, box.y + box.h / 2, BODY, theme.text)
	if r.undo != nil && is_there {
		if clicked, _ := text_button(id_of("undo"), "Undo", box.x + NEAR + text_w + APART, box.y + box.h / 2); clicked {
			r.undo(e)
			r.until = ui.now
			explorer_refresh(e, true)
		}
	}
}
