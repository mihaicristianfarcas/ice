package ice

import "core:mem/virtual"
import "core:strings"

// Where the reader is, and what they see there.
//
// Pages stack: the list of apps, then what is inside the line that was clicked, down to a single connection. `pages` are
// the ones that are open. One that was closed goes on in `landing` until its line is back in its list, and can be called
// back from there, so that every motion can be turned around.

List :: struct {
	scroll:    Scroll,
	selection: string, // owned, the row the arrow keys are on
	order:     [dynamic]string, // owned
	is_new:    bool, // another question: rows come at once, and in their own order
}

Page :: struct {
	n:         int, // tells pages apart
	arena:     virtual.Arena, // for what follows
	is_trace:  bool,
	scope:     Scope,
	has_line:  bool, // it grew out of a line. Otherwise it fades in where it stands
	line:      Line,
	origin:    Scope, // the list it came from, which decides what its row looked like
	level:     int, // and how deep that is
	was_selected: bool,
	title:     string,
	app:       App_Party,
	top:       f32, // where its row is
	way:       Spring, // 0 in its list, 1 on the page
	pace:      f32,
	list:      List,
	board:     ^Board,
	trace:     ^Trace,
	stop:      Stop_Kind,
	stop_step: int, // which way the last step along the line went, so its words can come from that side
	stop_count: int, // and how often there was one
	shows_more: bool,
	exchange:  u64, // one request, opened from inside the Talked stop
	packet:    u64, // or one packet, by its number
	shows_headers: bool,
	layer:     int, // of the packet, which its bytes are lit for. -1: the innermost
	scroll:    Scroll,
}

Receipt :: struct {
	text:  string,
	until: f64,
	n:     int,
	undo:  proc(e: ^Explorer),
	flag:  Flag, // what `undo` takes back
	app:   string, // owned
}

// What fills the window. Settings and packets lie over the lines, which stay where they were.
Screen :: enum u8 { Explorer, Settings, Packets }

Explorer :: struct {
	store:        ^Store,
	control:      ^Control,
	screen:       Screen,
	settings:     Settings_Page,
	packets:      Packets_Page,
	home:         List,
	board:        ^Board,
	pages:        [dynamic]^Page,
	landing:      [dynamic]^Page,
	filter:       Filter,
	span:         Span,
	marks:        [dynamic]Snapshot, // owned, the newest first
	mark:         string, // the name of the one that is looked back to, "" for a span
	search:       Field,
	is_searching: bool,
	receipt:      Receipt,
	pages_made:   int,
	seen_version: int, // the store's, when the lines were last made
	older:        ^Older, // what only totals are left of, once the lines reach that far back
	older_due:    f64,
	next_fold:    f64, // on the frame's clock
	fold_seconds: f64,
	clock_offset: f64, // from the frame's clock to the time of day
	bars:         map[Id]^Moving_Bars,
	code:         map[Id]^Code_Box,
}

explorer_make :: proc(store: ^Store) -> ^Explorer {
	e := new(Explorer)
	e.store = store
	e.seen_version = -1
	return e
}

explorer_free :: proc(e: ^Explorer) {
	for p in e.pages do page_free(p)
	for p in e.landing do page_free(p)
	delete(e.pages); delete(e.landing)
	view_list_free(&e.home)
	board_free(e.board)
	older_free(e.older)
	field_free(&e.search)
	marks_free(e)
	delete(e.receipt.app); delete(e.receipt.text)
	for _, b in e.bars do free(b)
	settings_free(&e.settings)
	packets_page_free(&e.packets)
	code_boxes_free(e)
	delete(e.code)
	delete(e.bars)
	free(e)
}

@(private = "file")
view_list_free :: proc(l: ^List) {
	delete(l.selection)
	for id in l.order do delete(id)
	delete(l.order)
}

page_free :: proc(p: ^Page) {
	view_list_free(&p.list)
	board_free(p.board)
	trace_free(p.trace)
	virtual.arena_destroy(&p.arena)
	free(p)
}

explorer_now :: proc(e: ^Explorer) -> Moment { return ui.now + e.clock_offset }

current_page :: proc(e: ^Explorer) -> ^Page { return len(e.pages) == 0 ? nil : e.pages[len(e.pages) - 1] }

current_list :: proc(e: ^Explorer) -> (list: ^List, board: ^Board) {
	p := current_page(e)
	if p == nil do return &e.home, e.board
	if p.is_trace do return nil, nil
	return &p.list, p.board
}

is_searching :: proc(e: ^Explorer) -> bool { return len(e.pages) == 0 && strings.trim_space(field_text(&e.search)) != "" }

// ── Keeping up ──

@(private = "file")
question :: proc(e: ^Explorer, scope: Scope) -> Question {
	return {scope, scope.kind == .All ? e.filter : .All, scope.kind == .All ? field_text(&e.search) : "", e.span, explorer_now(e), mark_of(e), older_of(e)}
}

// Every connection behind the lines on the page, or the one that is open. The list lives as long as this frame.
flows_shown :: proc(e: ^Explorer) -> []^Flow {
	shown := make([dynamic]^Flow, context.temp_allocator)
	p := current_page(e)
	if p != nil && p.is_trace {
		if p.trace != nil do if f := store_flow(e.store, p.trace.flow_id); f != nil do append(&shown, f)
		return shown[:]
	}
	board_free(board_make(e.store, question(e, p == nil ? {} : p.scope), &shown))
	return shown[:]
}

@(private = "file")
order_clear :: proc(l: ^List) {
	for id in l.order do delete(id)
	clear(&l.order)
	l.is_new = true
}

// Makes the lines again, when something changed or time moved on by one bar. Folding a long history takes longer, so it
// is done less often: never more than a fiftieth of one core.
explorer_refresh :: proc(e: ^Explorer, force := false) {
	older_refresh(e)
	due := ui.now >= e.next_fold
	if !force && !(due && (e.seen_version != e.store.version || bars_are_due(e))) {
		if e.seen_version != e.store.version do wake(e.next_fold - ui.now)
		else do wake(next_bar(e))
		return
	}
	began := clock_seconds()
	e.seen_version = e.store.version
	p := current_page(e)
	if p == nil || p.is_trace {
		board_free(e.board)
		e.board = board_make(e.store, question(e, {}))
		board_arrange(e.board, &e.home.order)
	}
	if p != nil && !p.is_trace {
		board_free(p.board)
		p.board = board_make(e.store, question(e, p.scope))
		board_arrange(p.board, &p.list.order)
	}
	if p != nil && p.is_trace do trace_refresh(e, p)
	took := clock_seconds() - began
	e.next_fold = ui.now + max(0.2, 50 * took)
	wake(max(next_bar(e), e.next_fold - ui.now))
}

@(private = "file")
current_axis_end :: proc(e: ^Explorer) -> Moment {
	_, b := current_list(e)
	return b != nil ? b.end : e.board != nil ? e.board.end : 0
}

@(private = "file")
is_counting :: proc(e: ^Explorer) -> bool {
	p := current_page(e)
	return p != nil && p.is_trace && p.trace != nil && p.trace.is_open
}

@(private = "file")
bars_are_due :: proc(e: ^Explorer) -> bool {
	return explorer_now(e) >= current_axis_end(e) || is_counting(e)
}

// Seconds until the lines move on by themselves. An open connection counts its seconds.
@(private = "file")
next_bar :: proc(e: ^Explorer) -> f64 {
	rest := max(0.05, current_axis_end(e) - explorer_now(e))
	return is_counting(e) ? min(1, rest) : rest
}

@(private = "file")
trace_refresh :: proc(e: ^Explorer, p: ^Page) {
	// Gone from memory while somebody reads it: then it stays as it was.
	f := p.trace == nil ? nil : store_flow(e.store, p.trace.flow_id)
	if f == nil do return
	trace_free(p.trace)
	p.trace = trace_make(e.store, f, explorer_now(e))
}

resort :: proc(e: ^Explorer) {
	order_clear(&e.home)
	e.home.scroll = {}
	explorer_refresh(e, true)
	ui.again = true
}

// ── Going in and out ──

page_make :: proc(e: ^Explorer, title: string, app: App_Party) -> ^Page {
	p := new(Page)
	_ = virtual.arena_init_growing(&p.arena, 16 * 1024)
	a := virtual.arena_allocator(&p.arena)
	e.pages_made += 1
	p.n = e.pages_made
	p.title, p.app = strings.clone(title, a), app_clone(app, a)
	p.pace = MOVE
	p.list.is_new = true
	return p
}

@(private = "file")
line_clone :: proc(l: Line, a := context.allocator) -> Line {
	c := l
	c.id, c.app = strings.clone(l.id, a), app_clone(l.app, a)
	c.site = {strings.clone(l.site.id, a), strings.clone(l.site.name, a)}
	c.host = strings.clone(l.host, a)
	c.opens = nil
	return c
}

row_top :: proc(list: ^List, index: int) -> f32 { return LIST_TOP + NEAR + f32(index) * ROW - list.scroll.at }

list_select :: proc(l: ^List, id: string) {
	if l.selection == id do return
	fresh := strings.clone(id)
	delete(l.selection)
	l.selection = fresh
}

open_line :: proc(e: ^Explorer, index: int, is_hurried := false) {
	list, board := current_list(e)
	if board == nil || index < 0 || index >= len(board.lines) do return
	line := board.lines[index]
	level := len(e.pages)

	// Its own page is still on the way home, so that turns around.
	for p, i in e.landing do if p.level == level && p.has_line && p.line.id == line.id {
		ordered_remove(&e.landing, i)
		append(&e.pages, p)
		p.way.target = 1
		list_select(list, p.line.id)
		explorer_refresh(e, true)
		ui.again = true
		return
	}

	p: ^Page
	origin := level == 0 ? Scope{} : e.pages[level - 1].scope
	switch to in line.opens {
	case Scope:
		p = page_make(e, line.app.name, line.app)
		p.scope = {to.kind, strings.clone(to.id, virtual.arena_allocator(&p.arena))}
	case u64:
		f := store_flow(e.store, to)
		if f == nil do return
		p = page_make(e, line.app.name, line.app)
		p.is_trace = true
		p.trace = trace_make(e.store, f, explorer_now(e))
		if flag, has := line.flag.?; has && level == 0 && e.filter == .To_Look_At {
			p.stop = stop_for(p.trace, flag)
		}
	case: return
	}
	a := virtual.arena_allocator(&p.arena)
	p.line, p.has_line, p.level = line_clone(line, a), true, level
	p.origin = {origin.kind, strings.clone(origin.id, a)}
	p.was_selected = true
	p.top = row_top(list, index)
	p.pace = is_hurried ? MOVE_HURRIED : MOVE
	p.way = {target = 1}
	list_select(list, p.line.id)
	append(&e.pages, p)
	explorer_refresh(e, true)
	ui.again = true
}

stop_for :: proc(t: ^Trace, flag: Flag) -> Stop_Kind {
	for s in t.story.stops do if s.kind == flag_home(flag) do return s.kind
	return .Connected
}

// The ends of a line are doors: the app leads to everywhere it goes, the site to everything that goes there.
enter :: proc(e: ^Explorer, scope: Scope, title: string, app: App_Party) {
	for p, i in e.pages do if !p.is_trace && p.scope == scope {
		// Already came through there, so this is the way back.
		for len(e.pages) > i + 1 do close_page(e)
		return
	}
	p := page_make(e, title, app)
	p.scope = {scope.kind, strings.clone(scope.id, virtual.arena_allocator(&p.arena))}
	p.way = {1, 0, 1}
	pages_replace(e, p)
}

// Only this page is open from now on.
pages_replace :: proc(e: ^Explorer, p: ^Page) {
	for old in e.pages do page_free(old)
	clear(&e.pages)
	for old in e.landing do page_free(old)
	clear(&e.landing)
	append(&e.pages, p)
	explorer_refresh(e, true)
	ui.again = true
}

close_page :: proc(e: ^Explorer, is_hurried := false) {
	if len(e.pages) == 0 do return
	p := pop(&e.pages)
	list, _ := current_list(e)
	// The list kept up in the meantime, so the line goes home to where its row is now.
	explorer_refresh(e, true)
	_, board := current_list(e)
	if p.has_line && board != nil do for line, i in board.lines do if line.id == p.line.id do p.top = row_top(list, i)
	p.pace = is_hurried ? MOVE_HURRIED : MOVE
	p.way.target = 0
	if !p.has_line do p.way = {}
	append(&e.landing, p)
	ui.again = true
}

// Esc: closes the innermost thing first.
back :: proc(e: ^Explorer, is_hurried := false) {
	p := current_page(e)
	switch {
	case packets_back(e):
	case e.screen != .Explorer: e.screen = .Explorer
	case e.control.setup.is_shown: setup_leave(e)
	case p != nil && (p.exchange != 0 || p.packet != 0): p.exchange, p.packet, p.scroll = 0, 0, {}; p.stop_count += 1
	case p != nil && p.stop != .None: go_to_stop(p, .None)
	case p != nil: close_page(e, is_hurried)
	case e.is_searching || field_text(&e.search) != "": search_clear(e)
	case e.filter != .All: show_filter(e, .All)
	case: list_select(&e.home, "")
	}
	ui.again = true
}

go_home :: proc(e: ^Explorer, filter: Filter) {
	e.screen = .Explorer
	setup_leave(e)
	for len(e.pages) > 1 do page_free(pop(&e.pages))
	if len(e.pages) == 1 do close_page(e, true)
	show_filter(e, filter)
}

show_filter :: proc(e: ^Explorer, filter: Filter) {
	if filter == e.filter && field_text(&e.search) == "" do return
	e.filter = filter
	field_set(&e.search, "")
	e.is_searching = false
	list_select(&e.home, "")
	resort(e)
}

show_span :: proc(e: ^Explorer, span: Span) {
	if span == e.span && e.mark == "" do return
	// "New" was asked of the mark, not of the hour or day chosen now.
	if e.mark != "" { text_set(&e.mark, ""); if e.filter == .New do e.filter = .All }
	e.span = span
	if span == .Week && e.filter == .New do e.filter = .All
	resort(e)
}

search_clear :: proc(e: ^Explorer) {
	field_set(&e.search, "")
	e.is_searching = false
	resort(e)
}

move_selection :: proc(e: ^Explorer, delta: int) {
	list, board := current_list(e)
	if board == nil || len(board.lines) == 0 do return
	at := -1
	for line, i in board.lines do if line.id == list.selection do at = i
	at = at < 0 ? (delta > 0 ? 0 : len(board.lines) - 1) : clamp(at + delta, 0, len(board.lines) - 1)
	list_select(list, board.lines[at].id)
	scroll_show(&list.scroll, NEAR + f32(at) * ROW, NEAR + f32(at + 1) * ROW, gfx.size.y - LIST_TOP)
	ui.again = true
}

open_selection :: proc(e: ^Explorer) {
	list, board := current_list(e)
	if board == nil do return
	for line, i in board.lines do if line.id == list.selection { open_line(e, i, true); return }
	if is_searching(e) do open_line(e, 0, true)
}

// ── Along the line ──

go_to_stop :: proc(p: ^Page, stop: Stop_Kind) {
	from, to := -1, -1
	for s, i in p.trace.story.stops {
		if s.kind == p.stop do from = i
		if s.kind == stop do to = i
	}
	p.stop_step = stop == .None || p.stop == .None ? 0 : to > from ? 1 : -1
	p.stop, p.shows_more, p.scroll = stop, false, {}
	p.exchange, p.packet = 0, 0
	p.stop_count += 1
	ui.again = true
}

step_stop :: proc(p: ^Page, delta: int) {
	stops := p.trace.story.stops
	at := -1
	for s, i in stops do if s.kind == p.stop do at = i
	next := at < 0 ? (delta > 0 ? 0 : len(stops) - 1) : at + delta
	if next < 0 || next >= len(stops) do return
	go_to_stop(p, stops[next].kind)
	p.stop_step = delta
}

// To the connection before or after, between the same two ends.
step_connection :: proc(e: ^Explorer, p: ^Page, delta: int) {
	next := p.trace.position + delta
	if next < 0 || next >= len(p.trace.siblings) do return
	f := store_flow(e.store, p.trace.siblings[next])
	if f == nil do return
	trace_free(p.trace)
	p.trace = trace_make(e.store, f, explorer_now(e))
	has_stop := false
	for s in p.trace.story.stops do if s.kind == p.stop do has_stop = true
	if !has_stop do p.stop = .None
	p.exchange, p.packet = 0, 0
	p.stop_step = 0
	p.stop_count += 1
	ui.again = true
}

// ── Saying what happened ──

say :: proc(e: ^Explorer, text: string, undo: proc(e: ^Explorer) = nil) {
	fresh := strings.clone(text)
	delete(e.receipt.text)
	e.receipt.text, e.receipt.undo = fresh, undo
	e.receipt.until = ui.now + 6
	e.receipt.n += 1
	ui.again = true
}

mute :: proc(e: ^Explorer, flag: Flag, app: App_Party) {
	store_mute(e.store, flag, app.id, true)
	delete(e.receipt.app)
	e.receipt.app, e.receipt.flag = strings.clone(app.id), flag
	notices_drop(e.control, flag, app.id)
	say(e, strings.concatenate({"Ice won’t point this out for ", app.name, " again."}, context.temp_allocator), proc(e: ^Explorer) {
		store_mute(e.store, e.receipt.flag, e.receipt.app, false)
	})
	explorer_refresh(e, true)
}

// ── Keys ──

explorer_key :: proc(e: ^Explorer, k: Key_Press) {
	p := current_page(e)
	is_trace := p != nil && p.is_trace
	if k.command && k.key == .Letter && k.letter == ',' { settings_show(e, e.settings.tab); return }
	if k.command && k.key == .Letter && k.letter == 'e' { packets_show(e); return }
	if packets_key(e, k) do return
	if e.screen != .Explorer || e.control.setup.is_shown {
		if k.key == .Escape || k.command && k.key == .Letter && k.letter == '[' do back(e, true)
		else if k.command && k.key == .Letter && k.letter >= '1' && k.letter <= '3' do go_home(e, Filter(k.letter - '1'))
		return
	}
	if k.command {
		if k.key == .Letter do switch k.letter {
		case 'f': if p == nil do e.is_searching = true; ui.again = true
		case '[': back(e, true)
		case '1': go_home(e, .All)
		case '2': go_home(e, .To_Look_At)
		case '3': go_home(e, .New)
		case 'p': if k.shift do pause(e, !e.store.is_paused)
		case: if p == nil && field_key(&e.search, k) do resort(e)
		} else if p == nil && field_key(&e.search, k) {
			resort(e)
		}
		return
	}
	#partial switch k.key {
	case .Escape: back(e, true)
	case .Enter: if !is_trace do open_selection(e)
	case .Up, .Down:
		delta := k.key == .Up ? -1 : 1
		if is_trace do step_connection(e, p, delta)
		else do move_selection(e, delta)
	case .Page_Up, .Page_Down: if !is_trace do move_selection(e, k.key == .Page_Up ? -8 : 8)
	case .Left, .Right:
		if is_trace do step_stop(p, k.key == .Left ? -1 : 1)
		// In the list these belong to the search field.
		else if p == nil do field_key(&e.search, k)
	case:
		if p == nil && field_key(&e.search, k) do resort(e)
	}
}

// Always there, so the first letter typed is the first letter searched.
explorer_type :: proc(e: ^Explorer, text: string) {
	if ui.menu.is_open || text == "" do return
	if ui.entry != nil { field_type(ui.entry, text); ui.again = true; return }
	if len(e.pages) > 0 || len(ui.sheets) > 0 || e.screen != .Explorer || e.control.setup.is_shown do return
	if ui.shows_focus && ui.focused != 0 && text == " " do return
	field_type(&e.search, text)
	list_select(&e.home, "")
	resort(e)
}

pause :: proc(e: ^Explorer, is_paused: bool) {
	e.store.is_paused = is_paused
	e.store.version += 1
	ui.again = true
}
