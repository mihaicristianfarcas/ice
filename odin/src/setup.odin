package ice

import "core:strings"

// The way from the first launch to Ice seeing every connection. It takes the place of the list until then, and is drawn as
// Ice draws a connection: one line with its stops, and one sentence about where it is.
//
// Every step is an answer from the system, so it goes on by itself, whatever the reader looks at.

Setup_Stage :: enum u8 { Start, Asking, Failed, Connecting, Unreachable, Not_Filtering, Done }
Setup_Stop :: enum u8 { Turned_On, Allowed, Watching }

Setup :: struct {
	is_shown:     bool,
	is_under_way: bool, // begun since Ice was opened
	is_refused:   bool,
	problem:      string, // owned
	began:        f64, // when the service should have been there, on the frame's clock
	opens_at_login: bool, // what the last page asks
	notifies:     bool,
}

SETUP_PATIENCE :: 10 // seconds. A service that starts answers within one or two

setup_stage :: proc(c: ^Control) -> Setup_Stage {
	if c.has_welcome do return c.status.problem != "" && !c.status.is_filtering ? .Not_Filtering : .Done
	if task_is_running(.Install) do return .Asking
	if c.setup.problem != "" do return .Failed
	if c.setup.began > 0 || c.presence == .Running do return c.setup.began > 0 && ui.now - c.setup.began > SETUP_PATIENCE ? .Unreachable : .Connecting
	return .Start
}

// Ice doesn't see everything, and there is a way to change that.
is_setup_unfinished :: proc(c: ^Control) -> bool { return !c.is_demo && c.presence != .Unsupported && setup_stage(c) != .Done }

setup_show :: proc(e: ^Explorer) {
	s := &e.control.setup
	s.is_shown, e.screen = true, .Explorer
	s.opens_at_login, s.notifies = true, true
	ui.again = true
}

// Not now. The line at the bottom of the list leads back here.
setup_leave :: proc(e: ^Explorer) {
	if !e.control.setup.is_shown do return
	e.control.setup.is_shown = false
	setup_seen(e)
	ui.again = true
}

@(private = "file")
setup_seen :: proc(e: ^Explorer) {
	if e.control.prefs.is_set_up do return
	p := e.control.prefs
	p.is_set_up = true
	prefs_set(e, p)
}

setup_begin :: proc(e: ^Explorer) {
	s := &e.control.setup
	text_set(&s.problem, "")
	s.began, s.is_under_way = 0, true
	task_start(.Install, proc(t: ^Task) { t.problem = strings.clone(service_install()) })
}

setup_installed :: proc(e: ^Explorer, problem: string) {
	c := e.control
	text_set(&c.setup.problem, problem)
	c.presence = service_presence()
	if problem != "" do return
	c.setup.began = ui.now
	control_link(e, tasks.wake_kind)
}

// The service answers. Whoever has been here before only came to turn it on again.
setup_connected :: proc(e: ^Explorer) {
	s := &e.control.setup
	was_under_way := s.is_under_way
	s.began, s.is_under_way = 0, false
	text_set(&s.problem, "")
	if !s.is_shown || !was_under_way do return
	if e.control.prefs.is_set_up && login_is_on() { s.is_shown = false; say(e, "Ice sees every connection again.") }
}

setup_finish :: proc(e: ^Explorer) {
	c := e.control
	s := &c.setup
	s.is_shown = false
	p := c.prefs
	p.is_set_up, p.notifies = true, s.notifies
	prefs_set(e, p)
	if s.opens_at_login != login_is_on() do login_change(e, s.opens_at_login)
	if c.login_problem != "" do say(e, c.login_problem)
	ui.again = true
}

login_change :: proc(e: ^Explorer, is_on: bool) { if may_change_things(e) do text_set(&e.control.login_problem, login_set(is_on)) }

// ── The page ──

@(private = "file")
Setup_Words :: struct { title, detail, action: string }

@(private = "file")
setup_words :: proc(c: ^Control, stage: Setup_Stage) -> Setup_Words {
	switch stage {
	case .Start: return {"See which apps go online, where they go, and how much they send.", SETUP_ASKS, "Turn on"}
	case .Asking: return {SETUP_ASKING, "", ""}
	case .Failed: return {"Ice wasn’t turned on.", c.setup.problem, "Try again"}
	case .Connecting: return {"Ice is starting to watch.", "", ""}
	case .Unreachable: return {"The part of Ice that watches doesn’t answer.", "Try again. If that doesn’t help, restart " + THIS_COMPUTER + ".", "Try again"}
	case .Not_Filtering: return {"Ice can’t watch every connection yet.", c.status.problem, "Try again"}
	case .Done: return {"Ice sees every connection now.", "", "Done"}
	}
	return {}
}

when ODIN_OS == .Darwin {
	@(private = "file") SETUP_ASKS :: "macOS asks for your password once, so that a part of Ice may watch in the background. Ice blocks nothing until you tell it to, and what it records stays on this Mac."
	@(private = "file") SETUP_ASKING :: "Type your password where macOS asks for it."
} else when ODIN_OS == .Windows {
	@(private = "file") SETUP_ASKS :: "Windows asks once whether Ice may make changes, so that a part of it may watch in the background. Ice blocks nothing until you tell it to, and what it records stays on this computer."
	@(private = "file") SETUP_ASKING :: "Choose Yes where Windows asks."
} else {
	@(private = "file") SETUP_ASKS :: "Your system asks for your password once, so that a part of Ice may watch in the background. Ice blocks nothing until you tell it to, and what it records stays on this computer."
	@(private = "file") SETUP_ASKING :: "Type your password where your system asks for it."
}

SETUP_STOP_WORDS := [Setup_Stop][2]string{.Turned_On = {"Turn on", "Turned on"}, .Allowed = {"Allow", "Allowed"}, .Watching = {"Watch", "Watching"}}

@(private = "file")
stops_behind :: proc(stage: Setup_Stage) -> int {
	switch stage {
	case .Start, .Failed: return 0
	case .Asking: return 1
	case .Connecting, .Unreachable, .Not_Filtering: return 2
	case .Done: return 3
	}
	return 0
}

setup_view :: proc(e: ^Explorer, width: f32) {
	c := e.control
	alpha := fade(id_of("setup"), c.setup.is_shown && e.screen == .Explorer, ENTER, FAST, AFTER, 0)
	if alpha <= 0 do return
	is_here := c.setup.is_shown && e.screen == .Explorer
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= alpha
	stage := setup_stage(c)
	if stage == .Connecting && c.setup.began > 0 do wake(c.setup.began + SETUP_PATIENCE - ui.now + 0.05)
	words := setup_words(c, stage)
	setup_line(stage, width)

	x: f32 = MARGIN
	y: f32 = HEAD_TOP + TRACE_HEIGHT + SECTION
	for line, i in text_wrap(words.title, TITLE, min(COLUMN, width)) {
		if i > 0 do y += TITLE_LEADING
		text_draw(line, x, y + TITLE_LINE / 2.0, TITLE, theme.text)
		y += TITLE_LINE
	}
	if words.detail != "" do y = paragraph(words.detail, x, y + NEAR, min(MEASURE, width), BODY, theme.muted)
	y += APART
	if stage == .Done {
		for k in 0 ..< 2 {
			title := k == 0 ? "Open Ice when you log in" : "Tell me when there’s something to look at"
			detail := k == 0 ? "So it’s there after a restart too." : "You hear about the same thing at most once a day."
			is_on := k == 0 ? &c.setup.opens_at_login : &c.setup.notifies
			if check_view(id_of("setup choice", "", k), x, y + BODY_LINE / 2, is_on^, BOX + NEAR + text_width(title, NAME)) && is_here do is_on^ = !is_on^
			text_draw(title, x + BOX + NEAR, y + BODY_LINE / 2, NAME, theme.text)
			y = paragraph(detail, x + BOX + NEAR, y + BODY_LINE + TIGHT - 2, MEASURE, SMALL, theme.muted) + NEAR
		}
		y += NEAR
	}
	if stage == .Asking || stage == .Connecting do spinner_view(x + 8, y + CONTROL / 2)
	at := x
	if words.action != "" {
		clicked, r := strong_button(id_of("setup action"), words.action, x, y)
		if clicked && is_here { if stage == .Done do setup_finish(e); else do setup_begin(e); return }
		at = r.x + r.w + NEAR
	} else {
		at += 16 + NEAR
	}
	if stage != .Done do if clicked, _ := quiet_button(id_of("setup later"), "Not now", at, y); clicked && is_here do setup_leave(e)
}

// From Ice to everything on this computer, as far as it has come.
@(private = "file")
setup_line :: proc(stage: Setup_Stage, width: f32) {
	x: f32 = MARGIN
	y: f32 = HEAD_TOP + HEADING / 2
	text_draw("Ice", x, y, NAME, theme.text)
	right_text("Every connection", x + width, y, NAME, theme.text)
	line_y: f32 = HEAD_TOP + TRACE_LINE
	behind := stops_behind(stage)
	last := len(Setup_Stop) - 1
	fill({x, line_y - THICKNESS / 2, width, THICKNESS}, theme.faint)
	// What is behind is drawn in full.
	fill({x, line_y - THICKNESS / 2, width * slide(id_of("setup line"), f32(min(behind, last)) / f32(last)), THICKNESS}, theme.text)
	for words, stop in SETUP_STOP_WORDS {
		i := int(stop)
		is_next, is_behind := i == behind, i < behind
		tone := stage == .Failed ? theme.danger : stage == .Unreachable || stage == .Not_Filtering ? theme.attention : theme.accent
		size: f32 = is_next ? CHOSEN_MARK : MARK
		at := x + clamp(width * f32(i) / f32(last), size / 2, width - size / 2)
		disc(at, line_y, size + 2 * MARK_GAP, theme.page)
		disc(at, line_y, size, is_next ? tone : is_behind ? theme.text : theme.faint)
		label := words[is_behind ? 1 : 0]
		w := text_width(label, NAME)
		left := i == 0 ? x : i == last ? x + width - w : at - w / 2
		text_draw(label, left, line_y + 30, NAME, is_next ? theme.text : theme.muted)
	}
}

// ── Taking Ice off this computer ──

remove_begin :: proc(e: ^Explorer) {
	c := e.control
	if !may_change_things(e) do return
	text_set(&c.remove_problem, "")
	// First everything lets go: what is blocked opens again, and nothing is read any more.
	if c.link != nil do link_send(c.link, Forget_Everything{})
	if login_is_on() do login_change(e, false)
	task_start(.Remove, proc(t: ^Task) {
		if service_presence() != .Unsupported && service_presence() != .Missing do t.problem = strings.clone(service_remove())
	})
}

setup_forgotten :: proc(e: ^Explorer) {}

// The service is gone, or it isn't and says why.
remove_done :: proc(e: ^Explorer, problem: string) {
	c := e.control
	if problem != "" { text_set(&c.remove_problem, strings.concatenate({"Nothing has changed. ", problem}, context.temp_allocator)); return }
	if c.is_trusted {
		if left := authority_untrust(c.authority); left != "" {
			text_set(&c.remove_problem, strings.concatenate({"The part that watches is gone, but " + THIS_COMPUTER + " still trusts Ice’s certificate. ", left}, context.temp_allocator))
			return
		}
	}
	c.is_trusted, c.has_welcome, c.presence = false, false, .Missing
	if c.folder != "" do authority_forget(c.folder)
	app.is_forgetting = true
	quit()
}
