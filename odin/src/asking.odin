package ice

import "core:fmt"
import "core:strings"

// An app wants out and no rule covers it. If nobody answers, it goes through when the line runs out. It lies over the page
// without stopping anybody from using it.

QUESTION_WIDTH :: 420

question_view :: proc(e: ^Explorer) {
	c := e.control
	ask: ^Ask
	if len(c.asks) > 0 do ask = &c.asks[0]
	if ask == nil do return
	kept := gfx.now
	defer gfx.now = kept
	shown := fade(id_of("question", "", int(ask.flow)), true, ENTER, FAST, 0, 0)
	gfx.now.alpha *= shown

	app := app_of(ask.program)
	host := ask.host != "" ? ask.host : address_text(ask.remote)
	room := f32(QUESTION_WIDTH - 2 * APART)
	words := text_wrap(fmt.tprintf("%s wants to reach %s", app.name, host), NAME, room - ICON - NEAR)
	owner := owner_of(ask.remote).organization
	detail := fmt.tprintf("%s%s%s", owner != "" ? fmt.tprintf("Run by %s. ", owner) : "", WITHOUT_ANSWER, len(c.asks) > 1 ? fmt.tprintf(" %d more waiting.", len(c.asks) - 1) : "")
	details := text_wrap(detail, SMALL, room - ICON - NEAR)
	head := f32(len(words)) * BODY_LINE + TIGHT + f32(len(details)) * SMALL_LINE
	height := 2 * APART + max(ICON, head) + NEAR + THICKNESS + NEAR + CONTROL
	is_home := len(e.pages) == 0 && e.screen == .Explorer && !c.setup.is_shown
	bottom: f32 = is_home ? APART : FOOTER + NEAR
	r := Rect{(gfx.size.x - QUESTION_WIDTH) / 2, gfx.size.y - bottom - height + (ui.less_motion ? 0 : (1 - shown) * NEAR), QUESTION_WIDTH, height}
	// The card belongs to itself: a click beside its buttons doesn't go to the row under it.
	touch(id_of("question card"), r)
	floating(r)
	fill_round(r, PANEL_CORNER, theme.page)
	stroke_round(r, PANEL_CORNER, theme.raised)

	x, y := r.x + APART, r.y + APART
	app_mark(app, x, y + max(ICON, head) / 2)
	ty := y + max(0, (ICON - head) / 2)
	for line in words { text_draw(line, x + ICON + NEAR, ty + BODY_LINE / 2, NAME, theme.text); ty += BODY_LINE }
	ty += TIGHT
	for line in details { text_draw(line, x + ICON + NEAR, ty + SMALL_LINE / 2, SMALL, theme.muted, true); ty += SMALL_LINE }
	y += max(ICON, head) + NEAR
	left := f32(clamp((ask.expires_at - explorer_now(e)) / max(1, ask.expires_at - ask.at), 0, 1))
	fill({x, y, room * left, THICKNESS}, theme.faint)
	ui.moves = true
	y += THICKNESS + NEAR

	flow := ask.flow
	right := x + room
	always_w, once_w := quiet_width("Always allow"), quiet_width("Allow once")
	if clicked, _ := quiet_button(id_of("always block"), "Always block", x, y); clicked { ask_answer(e, flow, false, true); return }
	if clicked, _ := quiet_button(id_of("allow once"), "Allow once", right - always_w - NEAR - once_w, y); clicked { ask_answer(e, flow, true, false); return }
	if clicked, _ := strong_button(id_of("always allow"), "Always allow", right - always_w, y); clicked do ask_answer(e, flow, true, true)
}

// ── What this system has no way for ──

// Windows can't hold a connection back while somebody thinks. It has refused this one, so the answer is about the next.
@(private = "file")
WITHOUT_ANSWER :: "This try was refused. The next one goes through if you don’t answer." when ODIN_OS == .Windows else "Goes through by itself if you don’t answer."

CANNOT_BLOCK :: "Windows doesn’t let Ice block connections right now. Ice shows what goes on, and your rules only point things out." when ODIN_OS == .Windows else
	"Ice can’t block connections here. It shows what goes on, and your rules only point things out." when ODIN_OS != .Darwin else
	"Only Apple’s own kind of network extension can block connections on a Mac. The Swift version of Ice has it. This one shows what goes on, and your rules only point things out."
CANNOT_READ :: "Ice can’t read what apps say here." when ODIN_OS != .Darwin else
	"Only Apple’s own kind of network extension can read along on a Mac. The Swift version of Ice has it."

// Straight to one connection, from the tray or a notification.
flow_open :: proc(e: ^Explorer, id: u64, stop: Stop_Kind) {
	f := store_flow(e.store, id)
	if f == nil do return
	for p in e.pages do if p.is_trace && p.trace.flow_id == id { go_to_stop(p, stop); return }
	p := page_make(e, app_of(f.program).name, app_of(f.program))
	p.is_trace = true
	p.trace = trace_make(e.store, f, explorer_now(e))
	for s in p.trace.story.stops do if s.kind == stop do p.stop = stop
	p.way = {1, 0, 1}
	pages_replace(e, p)
}

// ── What can be done with one connection ──

@(private = "file")
Footer_Act :: enum { None, Host_15, Host_60, Host, App_15, App_60, App, Read_App, Read_Host, Sentence, Address, JSON, Save_JSON, Save_HAR }

// Blocking, reading and recording, and taking it along. Returns where the next button would stand.
connection_actions :: proc(e: ^Explorer, p: ^Page, f: ^Flow, x, y: f32, is_open: bool) {
	c := e.control
	t := p.trace
	x := x
	button :: proc(id: Id, label: string, x: ^f32, y: f32, is_open: bool) -> bool {
		clicked, r := quiet_button(id, label, x^, y)
		x^ += r.w + NEAR
		return clicked && is_open
	}
	menu :: proc(id: Id, label: string, x: ^f32, y: f32, is_open: bool) -> (r: Rect, clicked: bool) {
		clicked, r = choice_button(id, label, x^, y)
		x^ += r.w + NEAR
		return r, clicked && is_open
	}
	blocks, reads, copies := id_of("block"), id_of("read"), id_of("copy")
	host := flow_destination(f)
	app := t.story.app.name

	if can(c, .Block) {
		if rule := blocking_rule(e, f); rule != 0 {
			if button(id_of("allow again"), "Allow again", &x, y, is_open) { rule_remove(e, rule); return }
		} else if r, clicked := menu(blocks, "Block", &x, y, is_open); clicked {
			menu_open(blocks, r)
			menu_add(t.story.host)
			menu_add("For 15 minutes", int(Footer_Act.Host_15)); menu_add("For an hour", int(Footer_Act.Host_60)); menu_add("Until I allow it", int(Footer_Act.Host))
			menu_add(fmt.tprintf("Everything from %s", app))
			menu_add("For 15 minutes", int(Footer_Act.App_15)); menu_add("For an hour", int(Footer_Act.App_60)); menu_add("Until I allow it", int(Footer_Act.App))
			menu_ready()
		}
	}
	if can(c, .Read) {
		// Where it already reads, this is where the reader stops it.
		if is_reading(c, f) {
			if button(id_of("stop reading"), "Stop reading", &x, y, is_open) { read_stop(e, f); return }
		} else if is_secured_only(t) && len(f.exchanges) == 0 {
			if r, clicked := menu(reads, "Read what’s inside", &x, y, is_open); clicked {
				menu_open(reads, r)
				menu_add(fmt.tprintf("Everything from %s", app), int(Footer_Act.Read_App))
				menu_add(fmt.tprintf("Only %s", t.story.host), int(Footer_Act.Read_Host))
				menu_ready()
			}
		}
	}
	if can(c, .Capture) && !flow_is_blocked(f) {
		is_on := is_recording(e, f)
		if button(id_of("record", "", int(is_on)), is_on ? "Stop recording" : "Record packets", &x, y, is_open) {
			if is_on do recording_stop(e)
			else { record_packets(e, f); go_to_stop(p, .Talked) }
			return
		}
	}
	if r, clicked := menu(copies, "Copy", &x, y, is_open); clicked {
		menu_open(copies, r)
		menu_add("As a sentence", int(Footer_Act.Sentence)); menu_add("Address", int(Footer_Act.Address)); menu_add("As JSON", int(Footer_Act.JSON))
		menu_add("Save")
		menu_add("As JSON…", int(Footer_Act.Save_JSON))
		if len(f.exchanges) > 0 do menu_add("Requests as HAR…", int(Footer_Act.Save_HAR))
		menu_ready()
	}
	if !is_open do return

	act := menu_choice(blocks)
	if act <= 0 do act = menu_choice(reads)
	if act <= 0 do act = menu_choice(copies)
	switch Footer_Act(max(0, act)) {
	case .None:
	case .Host_15: block_host(e, host, 15)
	case .Host_60: block_host(e, host, 60)
	case .Host: block_host(e, host, 0)
	case .App_15: block_app(e, f.program, 15)
	case .App_60: block_app(e, f.program, 60)
	case .App: block_app(e, f.program, 0)
	case .Read_App, .Read_Host: if !read_start(e, f, Footer_Act(act) == .Read_Host) do settings_show(e, .Reading)
	case .Sentence: copy_text(sentence_text(t.story.sentence)); say(e, "Copied.")
	case .Address: copy_text(address_text(f.remote)); say(e, "Copied.")
	case .JSON: copy_text(export_flows_json({f}, context.temp_allocator)); say(e, "Copied.")
	case .Save_JSON: file_save("connection.json", transmute([]u8)export_flows_json({f}, context.temp_allocator))
	case .Save_HAR: file_save("requests.har", transmute([]u8)export_har(f.exchanges[:], VERSION, context.temp_allocator))
	}
}

// ── This very file is fine ──

// Remembers this exact file, so a swapped one is noticed.
watch_file_view :: proc(e: ^Explorer, program: ^Program, x, y, width: f32) -> f32 {
	is_watched := pin_of(e.control, program.path) != nil
	y := y + APART
	clicked, r := quiet_button(id_of("watch file", "", int(is_watched)), is_watched ? "Stop watching this file" : "Watch this file", x, y)
	if clicked { if is_watched do pin_remove(e, program.path); else do pin_add(e, program) }
	words := is_watched ? "Ice takes this exact file as fine, and tells you if it’s ever replaced." : "Ice then takes this exact file as fine, and tells you if it’s ever replaced."
	left := x + r.w + NEAR
	bottom := paragraph(words, left, y + (CONTROL - BODY_LINE) / 2, width - r.w - NEAR, BODY, theme.muted)
	return max(bottom, y + CONTROL)
}

// ── The one thing about Ice itself that matters now ──

Standing :: struct { text, action: string, run: proc(e: ^Explorer) }

standing_of :: proc(e: ^Explorer) -> (s: Standing) {
	c := e.control
	change_rules :: proc(e: ^Explorer) { settings_show(e, .Rules) }
	switch {
	// A question for the reader comes first.
	case len(c.asks) > 0:
	case e.store.is_paused: s = {"Ice is paused. Nothing new is being recorded.", "Resume", proc(e: ^Explorer) { pause(e, false) }}
	case c.prefs.firewall.mode == .Lockdown && can(c, .Block): s = {"Lockdown is on. Only what your rules allow gets through.", "Change", change_rules}
	case c.is_demo:
	case c.has_welcome && c.status.problem != "": s = {strings.clone(c.status.problem, context.temp_allocator), "Open settings", proc(e: ^Explorer) { settings_show(e, .General) }}
	case record_problem(&app.record) != "": s = {text = record_problem(&app.record)}
	case is_setup_unfinished(c) && e.store.sees.connections: s = {"Ice sees open connections, but not lookups or encryption yet.", "Finish setup", setup_show}
	case is_setup_unfinished(c): s = {"Ice can’t read this computer’s connections yet.", "Finish setup", setup_show}
	case !e.store.sees.connections: s = {text = "Ice can’t read this computer’s connections."}
	}
	return
}
