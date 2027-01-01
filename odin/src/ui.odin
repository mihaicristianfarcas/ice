package ice

import "core:hash"
import "core:math"
import "core:strings"
import sdl "vendor:sdl3"

// How the interface behaves, whatever it looks like: what the pointer is on, what has the focus, what lies on top.
//
// A view says what it drew and where it can be hit. The next event is answered with the places of the frame that is on
// screen, because that is what the reader clicked on. Whatever lies on top (a sheet, and a menu above it) takes everything
// until it is gone: a click beside a menu and Esc close only that, Tab stays inside, and the focus goes back to where it was.

Id :: distinct u64

id_of :: proc(name: string, more: string = "", n: int = 0) -> Id {
	h := hash.fnv64a(transmute([]u8)name)
	h = hash.fnv64a(transmute([]u8)more, h ~ 0x9e3779b97f4a7c15)
	return Id(max(1, h ~ u64(n) * 0xff51afd7ed558ccd))
}

Cursor :: enum u8 { Arrow, Link, Text }

Hit :: struct {
	id:           Id,
	rect:         Rect,
	layer:        int,
	cursor:       Cursor,
	is_focusable: bool,
	acts_on_press: bool,
	is_text:      bool, // a line to type in, which takes the focus with a click too
}

Touch :: struct { hovered, pressed, clicked, focused: bool }

Key :: enum u8 { None, Escape, Enter, Tab, Up, Down, Left, Right, Home, End, Page_Up, Page_Down, Backspace, Delete, Letter }
Key_Press :: struct { key: Key, letter: rune, shift, command, alt: bool } // command: Ctrl, or Cmd on a Mac

UI :: struct {
	now:             f64, // the frame's time in seconds. Everything a frame draws takes it from here
	dt:              f32,
	frame:           int,
	mouse:           [2]f32,
	has_mouse:       bool,
	has_moved:       bool, // the pointer, since the last frame
	wheel:           f32, // in points, for what is under the pointer
	wheel_is_smooth: bool, // a trackpad, which already has its own momentum
	key:             Key_Press,
	typed:           string,
	editing:         string, // letters that an input method hasn't settled yet
	hits, drawn:     [dynamic]Hit, // of the frame being built, and of the one on screen
	layer:           int,
	hovered:         Id,
	pressed:         Id,
	clicked:         Id,
	focused:         Id,
	shows_focus:     bool, // somebody uses the keyboard
	cursor:          Cursor,
	fades:           map[Id]Fade,
	slides:          map[Id]Slide,
	menu:            Menu,
	sheets:          [dynamic; SHEETS_MAX]Sheet, // what lies over the page, the last one on top
	entry:           ^Field, // the line that is typed in, as long as it has the focus
	submitted:       Id, // Return was pressed in this one
	sheet_key:       Key_Press, // a key that the sheet on top may use
	moves:           bool, // something is on its way, so another frame follows
	only_bars:       bool, // and it's only bars, which are fine with 60 a second
	again:           bool, // something acted, so what was built is out of date already
	wake_after:      f64, // seconds until something is due, 0: nothing
	wake_at:         f64, // when something is due that has nothing to do with the picture, 0: nothing
	less_motion:     bool,
}

ui: UI

ui_close :: proc() {
	delete(ui.hits); delete(ui.drawn); delete(ui.fades); delete(ui.slides); delete(ui.editing); delete(ui.menu.items)
	ui = {}
}

ui_begin :: proc() {
	ui.frame += 1
	ui.moves, ui.again, ui.only_bars = false, false, true
	ui.wake_after = 0
	ui.layer = 0
	ui.entry = nil
	clear(&ui.hits)
}

ui_end :: proc() {
	ui.hits, ui.drawn = ui.drawn, ui.hits
	ui.sheet_key = {}
	ui.clicked, ui.submitted, ui.key, ui.typed, ui.wheel, ui.has_moved = 0, 0, {}, "", 0, false
	// Something else may be under the pointer now, though it never moved.
	before := ui.hovered
	hover_update()
	if ui.hovered != before do ui.again = true
	if len(ui.fades) > 256 {
		stale := make([dynamic]Id, context.temp_allocator)
		for id, f in ui.fades do if ui.frame - f.seen > 120 do append(&stale, id)
		for id in stale do delete_key(&ui.fades, id)
	}
}

wake :: proc(seconds: f64) { if ui.wake_after == 0 || seconds < ui.wake_after do ui.wake_after = max(0.001, seconds) }

// Also while nobody sees the window.
wake_later :: proc(seconds: f64) {
	at := ui.now + max(0.05, seconds)
	if ui.wake_at == 0 || at < ui.wake_at do ui.wake_at = at
}

moving :: proc() { ui.moves, ui.only_bars = true, false }

@(private = "file")
top_layer :: proc() -> int {
	top := 0
	for h in ui.drawn do top = max(top, h.layer)
	return top
}

@(private = "file")
hit_at :: proc(x, y: f32) -> ^Hit {
	top := top_layer()
	#reverse for &h in ui.drawn do if h.layer == top && rect_has(h.rect, x, y) do return &h
	return nil
}

@(private = "file")
hover_update :: proc() {
	h := ui.has_mouse ? hit_at(ui.mouse.x, ui.mouse.y) : nil
	ui.hovered = h == nil ? 0 : h.id
	ui.cursor = h == nil ? .Arrow : h.cursor
}

ui_mouse_move :: proc(x, y: f32) {
	ui.mouse, ui.has_mouse, ui.has_moved = {x, y}, true, true
	hover_update()
}

ui_mouse_leave :: proc() { ui.has_mouse = false; hover_update() }

ui_mouse_down :: proc(x, y: f32) {
	ui_mouse_move(x, y)
	ui.shows_focus = false
	h := hit_at(x, y)
	if ui.menu.is_open && (h == nil || h.id == ui.menu.id) {
		menu_close()
		ui.pressed = 0
		return
	}
	ui.pressed = h == nil ? 0 : h.id
	if h != nil && h.is_text do ui.focused = h.id
	else if ui.entry != nil do ui.focused = 0
	// What moves away from under the pointer has to act before the button comes up again.
	if h != nil && h.acts_on_press do ui.clicked = h.id
}

ui_mouse_up :: proc(x, y: f32) {
	ui_mouse_move(x, y)
	h := hit_at(x, y)
	if h != nil && h.id == ui.pressed && !h.acts_on_press do ui.clicked = h.id
	ui.pressed = 0
}

// The keys that belong to the focus and to what lies on top. False when a view should have it.
ui_key :: proc(k: Key_Press) -> bool {
	if ui.menu.is_open {
		menu_key(k)
		return true
	}
	#partial switch k.key {
	case .Tab:
		ui.shows_focus = true
		n, top := len(ui.drawn), top_layer()
		at := -1
		for h, i in ui.drawn do if h.id == ui.focused do at = i
		if at < 0 && k.shift do at = n
		for _ in 0 ..< n {
			at = (at + (k.shift ? n - 1 : 1)) %% n
			if ui.drawn[at].is_focusable && ui.drawn[at].layer == top { ui.focused = ui.drawn[at].id; break }
		}
		return true
	case .Enter:
		if ui.entry != nil { ui.submitted, ui.again = ui.focused, true; return true }
		if ui.shows_focus && ui.focused != 0 { ui.clicked = ui.focused; return true }
	case .Letter:
		if k.letter == ' ' && ui.entry == nil && ui.shows_focus && ui.focused != 0 { ui.clicked = ui.focused; return true }
	case .Escape:
		if len(ui.sheets) > 0 { sheet_close(); return true }
		if ui.shows_focus || ui.entry != nil { ui.shows_focus, ui.focused, ui.again = false, 0, true; return true }
	}
	if ui.entry != nil && field_key(ui.entry, k) { ui.again = true; return true }
	// What lies over the page keeps its keys from the page.
	if len(ui.sheets) > 0 || ui.entry != nil && !k.command { ui.sheet_key = k; ui.again = true; return true }
	ui.key = k
	return false
}

// ── What lies over the page ──

SHEETS_MAX :: 3

Sheet :: struct {
	id:    Id,
	focus: Id, // where the focus goes back to
	shows_focus: bool,
}

sheet_open :: proc(id: Id) {
	menu_close()
	if len(ui.sheets) == SHEETS_MAX || sheet_is_open(id) do return
	append(&ui.sheets, Sheet{id, ui.focused, ui.shows_focus})
	ui.focused, ui.again = 0, true
}

sheet_is_open :: proc(id: Id) -> bool {
	for s in ui.sheets do if s.id == id do return true
	return false
}

// Closes the one on top.
sheet_close :: proc() {
	if len(ui.sheets) == 0 do return
	s := pop(&ui.sheets)
	ui.focused, ui.shows_focus, ui.again = s.focus, s.shows_focus, true
}

// Draws the ground of a sheet in the middle of the window. Put `gfx.now` and `ui.layer` back with `sheet_end`.
sheet_begin :: proc(id: Id, width, height: f32) -> (r: Rect, kept: Drawing, is_shown: bool) {
	level := -1
	for s, i in ui.sheets do if s.id == id do level = i
	kept = gfx.now
	shown := fade(id_of("sheet", "", int(id)), level >= 0, ENTER, FAST, 0, 0)
	if level < 0 do return
	ui.layer = level + 1
	touch(id_of("sheet behind", "", int(id)), {0, 0, gfx.size.x, gfx.size.y})
	gfx.now.alpha = shown
	fill({0, 0, gfx.size.x, gfx.size.y}, with_alpha(theme.page, 0.6))
	r = {math.round((gfx.size.x - width) / 2), math.round(max(NEAR, (gfx.size.y - height) * 0.4)), width, height}
	floating(r)
	fill_round(r, PANEL_CORNER, theme.page)
	stroke_round(r, PANEL_CORNER, theme.raised)
	return r, kept, true
}

sheet_end :: proc(kept: Drawing) { gfx.now, ui.layer = kept, 0 }

// Return presses the button that a sheet is about, wherever the focus is.
sheet_enter :: proc() -> bool { return ui.sheet_key.key == .Enter || ui.submitted != 0 }

// Says where something can be hit, and tells what the last event did to it.
touch :: proc(id: Id, rect: Rect, cursor := Cursor.Arrow, is_focusable := false, acts_on_press := false, is_text := false) -> Touch {
	r := rect_common(rect, gfx.now.clip)
	// What the focus has scrolled away from is still there for Tab, with no place to be clicked.
	if r.w > 0 && r.h > 0 || is_focusable do append(&ui.hits, Hit{id, r, ui.layer, cursor, is_focusable, acts_on_press, is_text})
	t := Touch{ui.hovered == id && (ui.pressed == 0 || ui.pressed == id), ui.pressed == id && ui.hovered == id, ui.clicked == id, ui.shows_focus && ui.focused == id}
	if t.clicked do ui.again = true
	if t.focused {
		around := rect_inset(rect, -3, -3)
		stroke_round(around, CORNER, theme.accent)
	}
	return t
}

// 0 to 1 for something that is there or isn't. The first time it is asked for, it begins at `first`.
fade :: proc(id: Id, is_there: bool, seconds_in: f32 = FAST, seconds_out: f32 = FAST, delay: f32 = 0, first: f32 = -1) -> f32 {
	to: f32 = is_there ? 1 : 0
	f, is_known := ui.fades[id]
	if !is_known {
		f = {from = to, to = to}
		if first >= 0 && first != to do f = {from = first, to = to, start = ui.now + f64(delay), seconds = seconds_in}
	}
	f.seen = ui.frame
	fade_to(&f, to, ui.now, is_there ? seconds_in : seconds_out, is_there ? delay : 0)
	ui.fades[id] = f
	if fade_is_moving(f, ui.now) do moving()
	return fade_value(f, ui.now)
}

// ── Scrolling ──

Scroll :: struct {
	at, target: f32,
	moved_at:   f64,
}

SCROLL_NOTCH :: 56

// Everything that scrolls fades where it goes on, and only there. Put `gfx.now` back afterwards.
scroll_begin :: proc(s: ^Scroll, view: Rect, content: f32) {
	limit := max(0, content - view.h)
	if ui.wheel != 0 && ui.layer == len(ui.sheets) && !ui.menu.is_open && rect_has(view, ui.mouse.x, ui.mouse.y) {
		s.target = clamp(s.target - ui.wheel, 0, limit)
		if ui.wheel_is_smooth do s.at = s.target
		if limit > 0 do s.moved_at = ui.now
	}
	s.target = clamp(s.target, 0, limit)
	if s.at != s.target {
		s.at += (s.target - s.at) * (1 - math.exp(-ui.dt * 22))
		if abs(s.at - s.target) < 0.4 || ui.less_motion do s.at = s.target
		else do moving()
	}
	shown: f32 = 0
	if limit > 0 && s.moved_at > 0 {
		rest := f32(ui.now - s.moved_at)
		shown = 1 - ramp(rest, 0.9, 1.2)
		if rest < 0.9 do wake(f64(0.9 - rest))
		else if shown > 0 do moving()
	}
	if shown > 0 {
		h := max(28, view.h * view.h / content)
		fill_round({view.x + view.w - 9, view.y + 4 + (view.h - 8 - h) * s.at / limit, 4, h}, 2, with_alpha(theme.faint, shown))
	}
	gfx.now.clip = rect_common(gfx.now.clip, view)
	gfx.now.fade, gfx.now.fade_length = view, SECTION
	gfx.now.fade_top, gfx.now.fade_end = clamp(s.at / SECTION, 0, 1), clamp((limit - s.at) / SECTION, 0, 1)
}

scroll_show :: proc(s: ^Scroll, top, bottom, view: f32) {
	if top - SECTION < s.target do s.target = max(0, top - SECTION)
	else if bottom + SECTION > s.target + view do s.target = bottom + SECTION - view
}

// ── Menus ──

Menu_Item :: struct {
	label:    string, // owned
	action:   int, // 0 for a heading
	is_chosen: bool,
}

Menu :: struct {
	is_open:  bool,
	id:       Id, // whose menu it is
	anchor:   Rect,
	is_right: bool, // its right edge under the anchor's
	items:    [dynamic]Menu_Item,
	current:  int, // the row the pointer or the keys are on, -1: none
	chosen:   int, // what was chosen, until its owner has asked
	owner:    Id,
	focus:    Id, // where the focus goes back to
}

menu_open :: proc(id: Id, anchor: Rect, is_right := false) {
	menu_close()
	ui.menu.id, ui.menu.anchor, ui.menu.is_right = id, anchor, is_right
	ui.menu.is_open, ui.menu.focus = true, ui.focused
	ui.menu.current = -1
	ui.again = true
}

menu_add :: proc(label: string, action := 0, is_chosen := false) { append(&ui.menu.items, Menu_Item{strings.clone(label), action, is_chosen}) }

// Opened with the keyboard, the first row is ready for Return.
menu_ready :: proc() { if ui.shows_focus do menu_step(1) }

menu_close :: proc() {
	if !ui.menu.is_open do return
	for item in ui.menu.items do delete(item.label)
	clear(&ui.menu.items)
	ui.menu.is_open = false
	ui.focused = ui.menu.focus
	ui.again = true
}

@(private = "file")
menu_step :: proc(delta: int) {
	n := len(ui.menu.items)
	at := ui.menu.current
	if at < 0 && delta < 0 do at = n
	for _ in 0 ..< n {
		at = (at + delta) %% n
		if ui.menu.items[at].action != 0 { ui.menu.current = at; return }
	}
}

@(private = "file")
menu_pick :: proc(index: int) {
	if index < 0 || index >= len(ui.menu.items) || ui.menu.items[index].action == 0 do return
	ui.menu.chosen, ui.menu.owner = ui.menu.items[index].action, ui.menu.id
	menu_close()
}

@(private = "file")
menu_key :: proc(k: Key_Press) {
	#partial switch k.key {
	case .Escape, .Tab: menu_close()
	case .Up: menu_step(-1)
	case .Down: menu_step(1)
	case .Home: ui.menu.current = -1; menu_step(1)
	case .End: ui.menu.current = -1; menu_step(-1)
	case .Enter: menu_pick(ui.menu.current)
	case .Letter: if k.letter == ' ' do menu_pick(ui.menu.current)
	}
	ui.again = true
}

// What was chosen in its menu, once.
menu_choice :: proc(id: Id) -> int {
	if ui.menu.owner != id || ui.menu.chosen == 0 do return 0
	defer ui.menu.chosen, ui.menu.owner = 0, 0
	ui.again = true
	return ui.menu.chosen
}

menu_view :: proc() {
	m := &ui.menu
	is_shown := fade(id_of("menu"), m.is_open, FAST, 0.001)
	if !m.is_open do return
	ui.layer = SHEETS_MAX + 1
	defer ui.layer = 0
	width: f32
	height: f32 = 2 * TIGHT
	for item, i in m.items {
		width = max(width, text_width(item.label, item.action == 0 ? SMALL : BODY))
		height += item.action == 0 ? (i > 0 ? CONTROL + TIGHT : CONTROL) - TIGHT : CONTROL
	}
	width = math.ceil(width) + 2 * NEAR + 2 * TIGHT + 20
	// Under its button, or above it where there is no room, and never past the window.
	r := Rect{m.is_right ? m.anchor.x + m.anchor.w - width + NEAR : m.anchor.x, m.anchor.y + m.anchor.h + TIGHT, width, height}
	if r.y + r.h > gfx.size.y - NEAR do r.y = m.anchor.y - TIGHT - r.h
	r.x = clamp(r.x, NEAR, max(NEAR, gfx.size.x - r.w - NEAR))
	r.y = clamp(r.y, NEAR, max(NEAR, gfx.size.y - r.h - NEAR))

	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha = is_shown
	floating(r)
	fill_round(r, CORNER + TIGHT, theme.page)
	stroke_round(r, CORNER + TIGHT, theme.raised)
	touch(id_of("menu ground"), r)
	y := r.y + TIGHT
	for item, i in m.items {
		if item.action == 0 {
			if i > 0 do y += TIGHT
			text_draw(item.label, r.x + TIGHT + NEAR, y + (CONTROL - TIGHT) / 2, SMALL, theme.muted)
			y += CONTROL - TIGHT
			continue
		}
		row := Rect{r.x + TIGHT, y, r.w - 2 * TIGHT, CONTROL}
		t := touch(id_of("menu row", item.label, i), row, .Arrow)
		if t.hovered && ui.has_moved do m.current = i
		if m.current == i do fill_round(row, CORNER, theme.raised)
		text_draw(item.label, row.x + NEAR, row.y + CONTROL / 2, BODY, theme.text)
		if item.is_chosen do mark(.Check, {row.x + row.w - NEAR - 10, row.y + 8, 12, 12}, theme.text)
		y += CONTROL
		if t.clicked { menu_pick(i); break }
	}
}

// ── Buttons ──

BUTTON_PAD :: NEAR

quiet_width :: proc(label: string) -> f32 { return math.ceil(text_width(label, NAME)) + 2 * BUTTON_PAD }

// The one button for actions on a page.
quiet_button :: proc(id: Id, label: string, x, y: f32, is_enabled := true) -> (clicked: bool, r: Rect) {
	r = {x, y, quiet_width(label), CONTROL}
	t: Touch
	if is_enabled do t = touch(id, r, .Arrow, true)
	kept := gfx.now
	defer gfx.now = kept
	if !is_enabled do gfx.now.alpha *= DISABLED
	over := fade(id, t.hovered || ui.menu.is_open && ui.menu.id == id)
	down := fade(id_of("press", "", int(id)), t.pressed)
	give := ui.less_motion ? 0 : (1 - f32(PRESS_SCALE)) * down
	fill_round(rect_inset(r, r.w * give / 2, r.h * give / 2), CORNER, mix_color(theme.surface, theme.raised, over))
	text_draw(label, r.x + BUTTON_PAD, r.y + r.h / 2, NAME, theme.text)
	return t.clicked, r
}

// Words that act, where a filled button would be too loud.
text_button :: proc(id: Id, label: string, x, y: f32, style := NAME, is_current := false, is_tabular := false) -> (clicked: bool, r: Rect) {
	line: f32 = style.size >= 20 ? TITLE_LINE : BODY_LINE
	r = {x, y - line / 2, text_width(label, style, is_tabular), line}
	// Words are a small target, so it reaches a little past them.
	t := touch(id, rect_inset(r, -TIGHT, -TIGHT), .Arrow, true)
	over := fade(id, t.hovered || is_current || ui.menu.is_open && ui.menu.id == id)
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= 1 - 0.15 * fade(id_of("press", "", int(id)), t.pressed)
	text_draw(label, x, y, style, mix_color(theme.muted, theme.text, over), is_tabular)
	return t.clicked, r
}

cursor_show :: proc() {
	@(static) made: [Cursor]^sdl.Cursor
	@(static) shown := Cursor.Arrow
	if ui.cursor == shown do return
	shown = ui.cursor
	if made[shown] == nil do made[shown] = sdl.CreateSystemCursor(shown == .Link ? .POINTER : shown == .Text ? .TEXT : .DEFAULT)
	_ = sdl.SetCursor(made[shown])
}

// A value that glides to its new place. The first time it is asked for, it is there already.
Slide :: struct { using spring: Spring, seen: int }

slide :: proc(id: Id, to: f32, is_new := false) -> f32 {
	s, is_known := ui.slides[id]
	if !is_known || is_new || ui.less_motion || ui.frame - s.seen > 2 do s.spring = {to, 0, to}
	s.target, s.seen = to, ui.frame
	if spring_step(&s.spring, ui.dt, ENTER) do moving()
	if len(ui.slides) > 512 && !is_known do clear(&ui.slides)
	ui.slides[id] = s
	return s.value
}
