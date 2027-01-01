package ice

import "core:math/rand"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import sdl "vendor:sdl3"

// The real views on made-up traffic, with a clock of their own, clicked and typed at.

@(private = "file")
one_at_a_time: sync.Mutex // the interface is one, as in the app

@(private = "file")
Stage :: struct { surface: ^sdl.Surface, renderer: ^sdl.Renderer, demo: ^Demo, state: rand.Default_Random_State }

@(private = "file")
WIDTH, HEIGHT :: 1120, 700

@(private = "file")
stage_open :: proc(s: ^Stage, is_worst := false) {
	sync.lock(&one_at_a_time)
	s.surface = sdl.CreateSurface(WIDTH, HEIGHT, .RGBA32)
	s.renderer = sdl.CreateSoftwareRenderer(s.surface)
	gfx_open(s.renderer, 1)
	theme = colors_dark()
	ui.now = 100
	app.store = store_make()
	app.control = control_make("", true)
	app.explorer = explorer_make(app.store)
	app.explorer.control = app.control
	prefs_apply(app.explorer)
	app.explorer.clock_offset = SHOT_MOMENT - 100
	s.state = rand.create(11)
	context.random_generator = rand.default_random_generator(&s.state)
	s.demo = demo_make(is_worst, SHOT_MOMENT)
	events := make([dynamic]Event, context.temp_allocator)
	demo_past(s.demo, SHOT_MOMENT, &events)
	for e in events do store_apply(app.store, e)
	demo_settle(app.explorer, SHOT_MOMENT)
	pass(1.5)
}

@(private = "file")
stage_close :: proc(s: ^Stage) {
	// A click may have begun something that is still going on.
	for tasks.count > 0 {
		done := tasks_take()
		for task in done do task_free(task)
		delete(done)
		time.sleep(time.Millisecond)
	}
	demo_free(s.demo)
	explorer_free(app.explorer)
	control_free(app.control)
	store_free(app.store)
	app.explorer, app.store, app.control = nil, nil, nil
	ui_close()
	gfx_close()
	sdl.DestroyRenderer(s.renderer)
	sdl.DestroySurface(s.surface)
	sync.unlock(&one_at_a_time)
}

@(private = "file")
pass :: proc(seconds: f64) {
	for t := 0.0; t < seconds; t += 1.0 / 60 {
		ui.dt = 1.0 / 60
		ui.now += 1.0 / 60
		frame_build(WIDTH, HEIGHT)
		free_all(context.temp_allocator)
	}
}

@(private = "file")
click :: proc(x, y: f32) {
	ui_mouse_down(x, y)
	pass(1.0 / 60)
	ui_mouse_up(x, y)
	pass(1.0 / 60)
}

@(private = "file")
press :: proc(k: Key, letter: rune = 0, shift := false, command := false) {
	p := Key_Press{key = k, letter = letter, shift = shift, command = command}
	if !ui_key(p) do explorer_key(app.explorer, p)
	pass(1.0 / 60)
}

@(private = "file")
row_y :: proc(i: int) -> f32 { return LIST_TOP + NEAR + (f32(i) + 0.5) * ROW }

@(test)
a_line_opens_and_esc_goes_all_the_way_back :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	testing.expect(t, len(e.board.lines) > 4)
	click(150, row_y(0))
	testing.expect_value(t, len(e.pages), 1)
	pass(1)
	click(150, row_y(0))
	pass(1)
	testing.expect(t, len(e.pages) >= 1)
	for _ in 0 ..< 6 { press(.Escape); pass(1) }
	testing.expect_value(t, len(e.pages), 0)
	testing.expect_value(t, len(e.landing), 0)
}

@(test)
a_line_can_be_called_back_while_it_closes :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	open_line(e, 1)
	pass(0.08)
	page := current_page(e)
	press(.Escape)
	pass(0.05)
	testing.expect(t, len(e.landing) == 1 && page.way.value > 0 && page.way.value < 1)
	open_line(e, 1)
	testing.expect(t, current_page(e) == page, "the same page turns around")
	pass(1)
	testing.expect(t, page.way.value == 1 && len(e.landing) == 0)
}

@(test)
a_click_beside_a_menu_closes_the_menu_and_nothing_else :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	click_on(t, id_of("span"))
	testing.expect(t, ui.menu.is_open)
	click(150, row_y(2))
	testing.expect(t, !ui.menu.is_open && len(e.pages) == 0)
	// With the keys: down to the second, and Return.
	click_on(t, id_of("span"))
	press(.Down); press(.Down); press(.Enter)
	testing.expect_value(t, e.span, Span.Hour)
	click_on(t, id_of("span"))
	press(.Escape)
	testing.expect(t, !ui.menu.is_open && e.span == .Hour)
}

@(test)
typing_searches_at_once_and_esc_clears_it :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	all := len(e.board.lines)
	explorer_type(e, "tunes")
	pass(0.1)
	testing.expect_value(t, len(e.board.lines), 1)
	testing.expect_value(t, e.board.lines[0].app.name, "Music")
	press(.Escape)
	pass(0.1)
	testing.expect(t, field_text(&e.search) == "" && len(e.board.lines) == all)
}

@(test)
nothing_is_drawn_when_nothing_moves :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	pass(3)
	// Without news the lines still move on by one bar, a few seconds apart. In between there has to be rest.
	resting, frames := 0, 0
	for _ in 0 ..< 600 {
		pass(1.0 / 60)
		frames += 1
		if !ui.moves { resting += 1; testing.expect(t, ui.wake_after > 0, "a rest has to know when it ends") }
	}
	testing.expectf(t, resting > frames / 2, "rested in %d of %d frames", resting, frames)
}

@(test)
without_motion_a_page_is_simply_there :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	ui.less_motion = true
	open_line(app.explorer, 0)
	pass(2.0 / 60)
	testing.expect_value(t, current_page(app.explorer).way.value, 1)
}

@(test)
nobody_can_click_ice_into_pieces :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s, true)
	defer stage_close(&s)
	context.random_generator = rand.default_random_generator(&s.state)
	e := app.explorer
	now := f64(SHOT_MOMENT)
	texts := [?]string{"a", " ", "例え", "\x07", "example", "443", "…", "%s"}
	letters := [?]rune{'f', '[', '1', '2', '3', 'p', 'a', 'v', 'c', 'x'}
	for round in 0 ..< 6_000 {
		x, y := rand.float32() * WIDTH, rand.float32() * HEIGHT
		// Mostly where something is.
		if len(ui.drawn) > 0 && rand.float64() < 0.7 {
			h := ui.drawn[rand.int_max(len(ui.drawn))]
			x, y = h.rect.x + h.rect.w / 2, h.rect.y + h.rect.h / 2
		}
		switch rand.int_max(12) {
		case 0 ..= 4: click(x, y)
		case 5: ui_mouse_move(x, y); ui.wheel = rand.float32() * 400 - 200
		case 6 ..= 8:
			key := Key(1 + rand.int_max(int(max(Key)) - 1))
			press(key, 0, rand.float64() < 0.2, rand.float64() < 0.1)
		case 9: explorer_type(e, texts[rand.int_max(len(texts))])
		case 10: press(.Letter, letters[rand.int_max(len(letters))], rand.float64() < 0.5, true)
		case 11:
			events := make([dynamic]Event, context.temp_allocator)
			now += 1
			demo_step(s.demo, now, &events)
			for ev in events do store_apply(app.store, ev)
			if round % 500 == 0 do store_prune(app.store, now + FLOWS_AGE_MAX)
		}
		pass(rand.float64() * 0.05)
		if !testing.expect(t, len(e.pages) < 40 && len(ui.fades) < 5_000) do return
	}
}

@(test)
words_stay_inside_the_window :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s, true)
	defer stage_close(&s)
	long := strings.repeat("w", 400, context.temp_allocator)
	for width in ([]f32{10, 60, 200}) {
		testing.expect(t, text_width(text_fit(long, NAME, width), NAME) <= max(width, text_width("…", NAME)))
		for line in text_wrap(long, BODY, width) do testing.expect(t, text_width(line, BODY) <= max(width, text_width("w", BODY)))
	}
}

// Clicks in the middle of what was drawn under this name.
@(private = "file")
click_on :: proc(t: ^testing.T, id: Id, loc := #caller_location) {
	for h in ui.drawn do if h.id == id {
		click(h.rect.x + h.rect.w / 2, h.rect.y + h.rect.h / 2)
		pass(0.4)
		return
	}
	testing.fail_now(t, "nothing to click on", loc)
}

@(private = "file")
type_text :: proc(text: string) { explorer_type(app.explorer, text); pass(1.0 / 60) }

@(test)
settings_open_over_the_lines_and_leave_them_as_they_were :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	open_line(e, 0)
	pass(1)
	press(.Letter, ',', command = true)
	pass(1)
	testing.expect(t, e.screen == .Settings && len(e.pages) == 1)
	type_text("fetchit")
	testing.expect(t, field_text(&e.search) == "", "typing there doesn’t search")
	click_on(t, id_of("tab", "", int(Settings_Tab.Rules)))
	testing.expect_value(t, e.settings.tab, Settings_Tab.Rules)
	press(.Escape)
	pass(1)
	testing.expect(t, e.screen == .Explorer && len(e.pages) == 1)
}

@(test)
a_rule_is_turned_off_moved_and_removed :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	rules := &e.control.prefs.firewall
	settings_show(e, .Rules)
	pass(1)
	click_on(t, id_of("rule", "", 1))
	testing.expect(t, rules.rules[0].id == 1 && !rules.rules[0].is_on)
	click_on(t, id_of("rule down", "", 1))
	testing.expect(t, rules.rules[1].id == 1 && rules.rules[0].id == 2)
	click_on(t, id_of("remove rule", "", 1))
	testing.expect_value(t, len(rules.rules), 2)
}

@(test)
a_new_rule_is_typed_into_a_sheet_and_kept_with_return :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	settings_show(e, .Rules)
	rule_sheet_open(e)
	pass(1)
	click_on(t, id_of("rule entry", "", 0))
	type_text("198.51.100.0/24")
	click_on(t, id_of("rule entry", "", 1))
	type_text("99999")
	press(.Enter)
	testing.expect(t, len(ui.sheets) == 1 && len(e.control.prefs.firewall.rules) == 3, "no such port, so no rule")
	for _ in 0 ..< 3 do press(.Backspace)
	press(.Enter)
	pass(1)
	testing.expect_value(t, len(ui.sheets), 0)
	r := e.control.prefs.firewall.rules[0]
	testing.expect(t, r.address == "198.51.100.0/24" && r.port == 99 && r.action == .Block && r.site == "")
}

@(test)
esc_closes_a_sheet_and_only_the_sheet :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	settings_show(e, .Rules)
	rule_sheet_open(e)
	pass(1)
	click(MARGIN + 10, HEAD_TOP + HEADING / 2)
	pass(1)
	testing.expect(t, e.settings.tab == .Rules, "what lies under a sheet can’t be clicked")
	if len(ui.sheets) > 0 do press(.Escape)
	pass(1)
	testing.expect(t, len(ui.sheets) == 0 && e.screen == .Settings)
}

@(test)
a_question_goes_away_by_itself_and_an_answer_can_become_a_rule :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	demo_ask(e, explorer_now(e))
	pass(ASK_SECONDS + 0.5)
	asks_tidy(e)
	testing.expect_value(t, len(e.control.asks), 0)
	demo_ask(e, explorer_now(e))
	pass(1)
	click_on(t, id_of("always block"))
	testing.expect_value(t, len(e.control.asks), 0)
	r := e.control.prefs.firewall.rules[0]
	testing.expect(t, r.action == .Block && r.site == "downloads.example.dev" && r.path != "")
	click_on(t, id_of("undo"))
	testing.expect_value(t, len(e.control.prefs.firewall.rules), 3)
}

@(test)
a_connection_is_blocked_from_its_own_page_and_undone :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	flow_open(e, DEMO_READ, .None)
	pass(1)
	click_on(t, id_of("block"))
	testing.expect(t, ui.menu.is_open)
	press(.Down); press(.Enter)
	pass(0.5)
	r := e.control.prefs.firewall.rules[0]
	testing.expect(t, r.site == "weather.example.dev" && r.expires_at > explorer_now(e) + 800 && r.expires_at < explorer_now(e) + 901)
	click_on(t, id_of("undo"))
	testing.expect_value(t, len(e.control.prefs.firewall.rules), 3)
}

@(test)
a_request_opens_inside_its_connection_and_esc_leads_back_to_the_list :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	flow_open(e, DEMO_READ, .Talked)
	pass(1)
	click_on(t, id_of("request", "", 1101))
	p := current_page(e)
	testing.expect_value(t, p.exchange, 1101)
	// A wheel over a long body moves the body.
	press(.Escape)
	pass(0.5)
	testing.expect(t, p.exchange == 0 && p.stop == .Talked && len(e.pages) == 1)
	testing.expect(t, len(e.code) == 0, "bodies out of sight aren’t kept laid out")
}

// Every page with the longest names in the smallest window, and nothing crashes, leaks or never comes to rest.
@(test)
every_page_stands_the_worst_names :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s, true)
	defer stage_close(&s)
	e := app.explorer
	for &f in e.store.flows do if len(f.host) > 60 {
		append(&e.control.asks, wire_copy(Ask{flow = 7, program = f.program, host = f.host, remote = f.remote, port = 443, at = explorer_now(e), expires_at = explorer_now(e) + 60}))
		break
	}
	for tab in Settings_Tab { settings_show(e, tab); pass(0.3) }
	setup_show(e); pass(0.3); setup_leave(e)
	rule_sheet_open(e); pass(0.3); sheet_close(); pass(0.3)
	flow_open(e, DEMO_READ, .Talked)
	for x in store_flow(e.store, DEMO_READ).exchanges { inside_open(current_page(e), x.id, 0); pass(0.2) }
}

@(private = "file")
is_drawn :: proc(id: Id) -> bool {
	for h in ui.drawn do if h.id == id do return true
	return false
}

@(test)
what_is_saved_is_what_the_page_shows :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	count := 0
	for line in e.board.lines do count += line.connections
	testing.expect_value(t, len(flows_shown(e)), count)
	explorer_type(e, "example.org")
	pass(0.5)
	shown := flows_shown(e)
	testing.expect(t, len(shown) > 0 && len(shown) < count, "a search leaves out the rest")
	press(.Escape)
	pass(0.5)
	flow_open(e, DEMO_READ, .None)
	pass(1)
	shown = flows_shown(e)
	testing.expect(t, len(shown) == 1 && shown[0].id == DEMO_READ, "one that is open is the only one")
}

@(test)
packets_open_from_the_list_and_esc_leads_back_one_step_at_a_time :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	click_on(t, id_of("more"))
	testing.expect(t, ui.menu.is_open)
	press(.Escape)
	pass(0.3)
	testing.expect(t, !ui.menu.is_open && e.screen == .Explorer)

	packets_show(e)
	record_packets(e, store_flow(e.store, DEMO_READ))
	pass(1)
	p := packets_of(e)
	testing.expect_value(t, p.recording_problem, "")
	testing.expect(t, packets_count(p) > 5)
	row := packets_visible_row(p, 3)
	click_on(t, id_of("packet", "", int(row.number)))
	testing.expect(t, e.packets.is_open && p.selected != nil)
	click_on(t, id_of("follow"))
	testing.expect(t, e.packets.says_all)
	press(.Escape)
	pass(0.5)
	testing.expect(t, e.packets.is_open && !e.packets.says_all && is_drawn(id_of("follow")))
	press(.Escape)
	pass(0.5)
	testing.expect(t, !e.packets.is_open && e.screen == .Packets)
	press(.Escape)
	pass(1)
	testing.expect(t, e.screen == .Explorer && is_drawn(id_of("search")))
}

@(test)
since_a_mark_only_what_is_new_is_shown_and_forgetting_it_leads_back :: proc(t: ^testing.T) {
	s: Stage
	stage_open(&s)
	defer stage_close(&s)
	e := app.explorer
	mark_make(e)
	testing.expect_value(t, len(e.marks), 1)
	mark_make(e)
	testing.expect(t, len(e.marks) == 1, "one moment is marked once")
	name := strings.clone(e.marks[0].name)
	defer delete(name)
	show_mark(e, name)
	pass(0.5)
	testing.expect(t, len(e.board.lines) == 0 && e.filter == .New, "nothing is new yet")
	// The same program goes somewhere new, and somewhere it went before.
	old := e.store.flows[len(e.store.flows) - 1]
	for host, i in ([?]string{"new.example", old.host}) {
		p := new(Program)
		p.name, p.path, p.pid = strings.clone(old.program.name), strings.clone(old.program.path), old.program.pid
		p.bundle_id, p.file_name, p.is_system = strings.clone(old.program.bundle_id), strings.clone(old.program.file_name), old.program.is_system
		f := new(Flow)
		f.id, f.program, f.host, f.remote, f.remote_port = 9_900_000 + u64(i), p, strings.clone(host), address_v4(203, 0, 113, 250), 443
		f.started = explorer_now(e)
		f.last_moved, f.out = f.started, 100
		store_apply(e.store, f)
	}
	pass(1)
	testing.expectf(t, len(e.board.lines) == 1 && e.board.lines[0].is_new, "%d", len(e.board.lines))
	mark_forget(e, name)
	pass(0.5)
	testing.expect(t, len(e.marks) == 0 && e.mark == "" && e.filter == .All && len(e.board.lines) > 0)
}
