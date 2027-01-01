package ice

import "core:math"
import "core:strings"

// What can be set and typed: switches, choices, lines to type in, and the rows they stand in.

ENTRY_WIDTH :: 240
SWITCH_WIDTH, SWITCH_HEIGHT :: 34, 20
BOX :: 16

// ── Lines to type in ──

// The words, the caret and what is selected, in `r`. The caret shows while `is_typed` holds.
field_view :: proc(id: Id, f: ^Field, r: Rect, style: Style, hint: string, is_typed: bool) {
	text := field_text(f)
	y := r.y + r.h / 2
	tall := style.size >= 20
	t := touch(id, r, .Text, !tall, false, !tall)
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.clip = rect_common(gfx.now.clip, rect_inset(r, -2, 0))
	caret := text_width(text[:f.caret], style)
	editing := is_typed ? ui.editing : ""
	editing_w := text_width(editing, style)
	// A long text moves along with its caret.
	x := r.x - max(0, caret + editing_w - r.w + 2)
	if t.pressed {
		at := ui.mouse.x - x
		best: f32 = 1e9
		place := 0
		for i := 0; i <= len(text); i += 1 {
			if i < len(text) && text[i] & 0xc0 == 0x80 do continue
			if d := abs(text_width(text[:i], style) - at); d < best do best, place = d, i
		}
		if !f.is_dragged do f.anchor = place
		if f.caret != place || !f.is_dragged do ui.again = true
		f.caret, f.typed_at, f.is_dragged = place, ui.now, true
	} else {
		f.is_dragged = false
	}
	if text == "" && editing == "" do text_draw(text_fit(hint, style, r.w), x, y, style, theme.muted)
	half: f32 = tall ? 14 : 9
	if f.anchor != f.caret && is_typed {
		a, b := text_width(text[:min(f.caret, f.anchor)], style), text_width(text[:max(f.caret, f.anchor)], style)
		fill_round({x + a, y - half, b - a, 2 * half}, 4, with_alpha(theme.accent, 0.3))
	}
	text_draw(text[:f.caret], x, y, style, theme.text)
	if editing != "" {
		text_draw(editing, x + caret, y, style, theme.text)
		fill({x + caret, y + half - 1, editing_w, 1}, theme.muted)
	}
	text_draw(text[f.caret:], x + caret + editing_w, y, style, theme.text)
	if !is_typed do return
	// Half a second on, half a second off. It stays on for a while after somebody typed.
	beat := ui.now - f.typed_at
	if beat < 0.6 || int(beat * 2) % 2 == 0 do fill({x + caret + editing_w - 0.5, y - half + 2, 1.5, 2 * half - 4}, theme.accent)
	wake(0.5 - (beat - f64(int(beat * 2)) / 2))
}

// A field in a box of its own. True when Return was pressed in it.
entry_view :: proc(id: Id, f: ^Field, x, y: f32, hint: string, width: f32 = ENTRY_WIDTH) -> (submitted: bool) {
	r := Rect{x, y, width, CONTROL}
	is_typed := ui.focused == id
	if is_typed do ui.entry = f
	fill_round(r, CORNER, theme.surface)
	stroke_round(r, CORNER, is_typed ? theme.accent : theme.raised)
	field_view(id, f, rect_inset(r, NEAR - 2, 0), BODY, hint, is_typed)
	return ui.submitted == id
}

// ── Switches and choices ──

// True when it was turned over.
switch_view :: proc(id: Id, right, middle: f32, is_on: bool, is_enabled := true) -> bool {
	r := Rect{right - SWITCH_WIDTH, middle - SWITCH_HEIGHT / 2, SWITCH_WIDTH, SWITCH_HEIGHT}
	t: Touch
	if is_enabled do t = touch(id, r, .Arrow, true)
	kept := gfx.now
	defer gfx.now = kept
	if !is_enabled do gfx.now.alpha *= DISABLED
	over := fade(id_of("on", "", int(id)), is_on)
	fill_round(r, SWITCH_HEIGHT / 2, mix_color(theme.faint, theme.accent, over))
	disc(r.x + mix(SWITCH_HEIGHT / 2, SWITCH_WIDTH - SWITCH_HEIGHT / 2, over), middle, SWITCH_HEIGHT - 4, theme.page)
	return t.clicked
}

check_view :: proc(id: Id, x, middle: f32, is_on: bool, reach: f32) -> bool {
	r := Rect{x, middle - BOX / 2, BOX, BOX}
	// The words beside it are a part of what can be clicked.
	t := touch(id, {x, middle - CONTROL / 2, reach, CONTROL}, .Arrow, true)
	over := fade(id_of("on", "", int(id)), is_on)
	fill_round(r, 4, mix_color(theme.surface, theme.accent, over))
	if over < 1 do stroke_round(r, 4, with_alpha(theme.faint, 1 - over))
	if over > 0 do mark(.Check, rect_inset(r, 3, 3), with_alpha(theme.page, over))
	return t.clicked
}

// One of a few, chosen from a menu under it. `now` is where the choice stands, and what comes back is the new one or -1.
choice_view :: proc(id: Id, options: []string, now: int, right, y: f32, is_enabled := true) -> int {
	if picked := menu_choice(id); picked > 0 do return picked - 1
	label := now >= 0 && now < len(options) ? options[now] : ""
	w := choice_width(label)
	if clicked, r := choice_button(id, label, right - w, y, is_enabled); clicked {
		menu_open(id, r, true)
		for o, i in options do menu_add(o, i + 1, i == now)
		menu_ready()
	}
	return -1
}

CHEVRON :: 10

choice_width :: proc(label: string) -> f32 { return math.ceil(text_width(label, NAME)) + 2 * NEAR + CHEVRON + TIGHT }

// A button that opens a menu, and says so.
choice_button :: proc(id: Id, label: string, x, y: f32, is_enabled := true) -> (clicked: bool, r: Rect) {
	r = {x, y, choice_width(label), CONTROL}
	clicked = button_ground(id, r, is_enabled)
	kept := gfx.now
	defer gfx.now = kept
	if !is_enabled do gfx.now.alpha *= DISABLED
	text_draw(label, r.x + NEAR, r.y + r.h / 2, NAME, theme.text)
	mark(.Down, {r.x + r.w - NEAR - CHEVRON + 2, r.y + (r.h - CHEVRON) / 2, CHEVRON, CHEVRON}, theme.muted)
	return
}

@(private = "file")
button_ground :: proc(id: Id, r: Rect, is_enabled: bool, is_strong := false) -> bool {
	t: Touch
	if is_enabled do t = touch(id, r, .Arrow, true)
	kept := gfx.now
	defer gfx.now = kept
	if !is_enabled do gfx.now.alpha *= DISABLED
	over := fade(id, t.hovered || ui.menu.is_open && ui.menu.id == id)
	down := fade(id_of("press", "", int(id)), t.pressed)
	give := ui.less_motion ? 0 : (1 - f32(PRESS_SCALE)) * down
	color := is_strong ? with_alpha(theme.text, 1 - 0.15 * over) : mix_color(theme.surface, theme.raised, over)
	fill_round(rect_inset(r, r.w * give / 2, r.h * give / 2), CORNER, color)
	return t.clicked
}

// The one thing a page or a sheet is about.
strong_button :: proc(id: Id, label: string, x, y: f32, is_enabled := true) -> (clicked: bool, r: Rect) {
	r = {x, y, quiet_width(label), CONTROL}
	clicked = button_ground(id, r, is_enabled, true)
	kept := gfx.now
	defer gfx.now = kept
	if !is_enabled do gfx.now.alpha *= DISABLED
	text_draw(label, r.x + NEAR, r.y + r.h / 2, NAME, theme.page)
	return
}

// A small arrow that acts.
icon_button :: proc(id: Id, m: Mark, x, middle: f32, is_enabled := true) -> bool {
	r := Rect{x, middle - CONTROL / 2, CONTROL, CONTROL}
	clicked := button_ground(id, r, is_enabled)
	mark(m, rect_inset(r, 9, 9), with_alpha(theme.muted, is_enabled ? 1 : DISABLED))
	return clicked
}

// Something is being worked on. It turns, so it draws at the pace of the bars.
spinner_view :: proc(x, y: f32) {
	for i in 0 ..< 8 {
		angle := f32(i) * math.TAU / 8
		age := math.mod(f32(ui.now * 1.1) * 8 - f32(i) + 800, 8) / 8
		disc(x + math.cos(angle) * 6, y + math.sin(angle) * 6, 2.5, with_alpha(theme.muted, ui.less_motion ? 0.6 : 0.15 + 0.85 * (1 - age)))
	}
	ui.moves = true
}

// ── Rows ──

// Where the next row of a page with settings goes. What stands to its right is drawn first, because the words take what
// room is left.
Rows :: struct {
	x, y, width: f32,
	count:       int, // in this group
	scroll:      ^Scroll,
	view:        Rect,
}

ROW_PAD :: 10

rows_group :: proc(rows: ^Rows, title: string) {
	if rows.count > 0 do rows.y += APART + NEAR
	rows.count = 0
	if title == "" do return
	text_draw(title, rows.x, rows.y + BODY_LINE / 2, NAME, theme.text)
	rows.y += BODY_LINE + TIGHT
}

// A name, a sentence under it when it needs one, and `control` points of room on the right. Returns the middle of the first
// line, where the control belongs.
row_view :: proc(rows: ^Rows, title: string, detail: string = "", control: f32 = 0, detail_color: Color = {}, title_color: Color = {}) -> (middle: f32) {
	if rows.count > 0 do fill({rows.x, rows.y, rows.width, HAIRLINE}, theme.surface)
	rows.count += 1
	top := rows.y
	room := rows.width - (control > 0 ? control + APART : 0)
	middle = top + ROW_PAD + CONTROL / 2
	y := middle - BODY_LINE / 2
	for line, i in text_wrap(title, BODY, room) {
		if i > 0 do y += BODY_LINE
		text_draw(line, rows.x, y + BODY_LINE / 2, BODY, title_color.a > 0 ? title_color : theme.text)
	}
	y += BODY_LINE
	if detail != "" {
		y += TIGHT / 2
		for line in text_wrap(detail, SMALL, min(room, MEASURE)) {
			text_draw(line, rows.x, y + SMALL_LINE / 2, SMALL, detail_color.a > 0 ? detail_color : theme.muted)
			y += SMALL_LINE
		}
	}
	rows.y = max(top + 2 * ROW_PAD + CONTROL, y + ROW_PAD + (CONTROL - BODY_LINE) / 2)
	return
}

// A row with a switch. True when it was turned over.
switch_row :: proc(rows: ^Rows, id: Id, title, detail: string, is_on: bool, is_enabled := true) -> bool {
	middle := row_view(rows, title, detail, SWITCH_WIDTH)
	row_follows(rows, id, middle)
	return switch_view(id, rows.x + rows.width, middle, is_on, is_enabled)
}

// A row with one button.
button_row :: proc(rows: ^Rows, id: Id, title, detail, label: string, is_working := false, is_enabled := true, detail_color: Color = {}) -> bool {
	w := quiet_width(label)
	middle := row_view(rows, title, detail, w, detail_color)
	row_follows(rows, id, middle)
	right := rows.x + rows.width
	// What turns stands in the button's place, which stays as it is.
	if is_working { spinner_view(right - 8, middle); return false }
	clicked, _ := quiet_button(id, label, right - w, middle - CONTROL / 2, is_enabled)
	return clicked
}

choice_row :: proc(rows: ^Rows, id: Id, title, detail: string, options: []string, now: int, is_enabled := true) -> int {
	widest: f32
	for o in options do widest = max(widest, choice_width(o))
	middle := row_view(rows, title, detail, widest)
	row_follows(rows, id, middle)
	return choice_view(id, options, now, rows.x + rows.width, middle - CONTROL / 2, is_enabled)
}

note_row :: proc(rows: ^Rows, text: string, color: Color = {}) {
	rows.y += NEAR / 2
	rows.y = paragraph(text, rows.x, rows.y, min(rows.width, MEASURE), BODY, color.a > 0 ? color : theme.muted)
	rows.y += NEAR
	rows.count += 1
}

// Tab leads to a row out of sight, so the page comes along.
row_follows :: proc(rows: ^Rows, id: Id, middle: f32) {
	if !ui.shows_focus || ui.focused != id || rows.scroll == nil do return
	if middle > rows.view.y + SECTION && middle < rows.view.y + rows.view.h - SECTION do return
	at := middle - rows.view.y + rows.scroll.at
	scroll_show(rows.scroll, at - CONTROL, at + CONTROL, rows.view.h)
	if rows.scroll.target != rows.scroll.at do moving()
}

trimmed :: proc(f: ^Field) -> string { return strings.to_lower(strings.trim_space(field_text(f)), context.temp_allocator) }
