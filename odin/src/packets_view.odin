package ice

import "core:fmt"
import "core:mem/virtual"
import "core:strings"

// Every packet on a network, for when one connection isn't enough. It works like the lines: a list, and the inside of
// whatever is clicked. The state behind it is in packets.odin.

@(private = "file")
APP_CELL, FROM_CELL, TO_CELL :: 120, 150, 170
@(private = "file")
LAYER_CELL :: 180 // leaves the bytes beside it exactly the room of sixteen in a row

Packets_Page :: struct {
	state:      ^Packets, // made when somebody first looks for packets
	filter:     Field,
	filter_hash: u64, // of the words the packets were asked about
	scroll:     Scroll,
	limit_before: f32, // how far it could be scrolled in the last frame
	one_scroll: Scroll,
	one_height: f32,
	is_open:    bool, // one packet, `state.selected`
	says_all:   bool, // the whole conversation it belongs to
	as_bytes:   bool,
	layer:      int, // which its bytes are lit for. -1: the innermost
	changes:    int,
	flow:       u64, // the connection that is recorded, 0: a whole network
	needs_service: bool,
	saves_visible: bool,
}

packets_page_free :: proc(p: ^Packets_Page) {
	if p.state != nil do packets_free(p.state)
	field_free(&p.filter)
	p^ = {}
}

packets_of :: proc(e: ^Explorer) -> ^Packets {
	if e.packets.state == nil do e.packets.state = packets_make(e.control.is_demo ? 0 : app.wake_kind)
	return e.packets.state
}

packets_show :: proc(e: ^Explorer) {
	packets_networks_look(packets_of(e))
	e.screen = .Packets
	e.packets.is_open, e.packets.says_all = false, false
	e.is_searching = false
	ui.again = true
}

// ── Recording ──

is_capturing :: proc(e: ^Explorer) -> bool { return e.packets.state != nil && e.packets.state.status.is_running }

is_recording :: proc(e: ^Explorer, f: ^Flow) -> bool { return e.packets.flow == f.id && is_capturing(e) }

recording_stop :: proc(e: ^Explorer) {
	if e.control.link != nil do link_send(e.control.link, Stop_Capture{})
	// What the service says next is what counts. Without one there is nobody to say it.
	if e.control.is_demo || !e.control.has_welcome do if p := e.packets.state; p != nil { status := p.status; status.is_running = false; status.problem = ""; packets_status(p, status) }
	ui.again = true
}

@(private = "file")
recording_start :: proc(e: ^Explorer) {
	p := packets_of(e)
	e.packets.needs_service = false
	if e.control.is_demo { packets_status(p, {is_running = true, network = "en0"}); demo_packets(e, store_flow(e.store, e.packets.flow)); return }
	if !can(e.control, .Capture) || e.control.link == nil {
		e.packets.needs_service = true
		packets_status(p, {problem = "Recording packets takes the part of Ice that setup turns on."})
		return
	}
	link_send(e.control.link, Start_Capture{packets_config(p)})
}

// Records the packets of one connection, or of the next ones like it, and nothing else, with a filter in the kernel.
record_packets :: proc(e: ^Explorer, f: ^Flow) {
	p := packets_of(e)
	if is_capturing(e) do recording_stop(e)
	packets_clear(p)
	packets_kind_set(p, .Every)
	field_set(&e.packets.filter, "")
	packets_recording_filter_set(p, capture_filter_for(f, e.store.flows[:]))
	packets_network_set(p, f.network)
	packets_monitor_set(p, false)
	e.packets.flow = f.id
	recording_start(e)
}

packets_came :: proc(e: ^Explorer, packets: []Captured) { packets_give(packets_of(e), packets); ui.again = true }

packets_told :: proc(e: ^Explorer, status: Capture_Status) { packets_status(packets_of(e), status); ui.again = true }

// Before each frame, and also while nobody looks, so that nothing waits.
packets_tick :: proc(e: ^Explorer) {
	if e.packets.state != nil && packets_work(e.packets.state) { wake(1.0 / 60); wake_later(0.05) }
}

// ── The list ──

@(private = "file")
network_name_short :: proc(n: Capture_Network) -> string {
	switch {
	case n.is_wifi: return "Wi-Fi"
	case n.is_loopback: return words_capital(THIS_COMPUTER)
	case n.words != "": return n.words
	}
	return n.name
}

@(private = "file")
network_detail :: proc(n: Capture_Network) -> string {
	name := network_name_short(n)
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, name)
	if !strings.contains(name, n.name) do fmt.sbprintf(&b, ", %s", n.name)
	if n.address != "" do fmt.sbprintf(&b, ", %s", n.address)
	return strings.to_string(b)
}

@(private = "file")
More :: enum { None, Open, Save, Save_Shown, Hold, Clear, Others, Limit, Unlimit, Near, Every_Channel, Channel }

// A name that opens a menu, in the words of the header.
@(private = "file")
menu_word :: proc(id: Id, label: string, x, y: f32, is_enabled := true) -> (clicked: bool, r: Rect) {
	kept := gfx.now
	defer gfx.now = kept
	if !is_enabled do gfx.now.alpha *= DISABLED
	w := text_width(label, NAME)
	clicked, r = text_button(id, label, x, y)
	mark(.Down, {x + w + TIGHT, y - 4, 10, 10}, theme.muted)
	return clicked && is_enabled, r
}

packets_view :: proc(e: ^Explorer, width: f32) {
	is_here := e.screen == .Packets
	alpha := fade(id_of("packets"), is_here, ENTER, FAST, AFTER, 0)
	if alpha <= 0 do return
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= alpha
	layer := ui.layer
	if !is_here do ui.layer = -1
	defer ui.layer = layer
	if e.packets.is_open && packets_of(e).selected != nil do one_view(e, width)
	else do list_of_packets(e, width)
}

@(private = "file")
list_of_packets :: proc(e: ^Explorer, width: f32) {
	page := &e.packets
	p := packets_of(e)
	is_on := p.status.is_running
	if h := u64(id_of(field_text(&page.filter))); h != page.filter_hash { page.filter_hash = h; packets_filter_set(p, field_text(&page.filter)); packets_work(p) }
	y: f32 = HEAD_TOP + HEADING / 2
	y_small := y + 0.3636 * (TITLE.size - BODY.size)
	right := MARGIN + width

	all, shown := packets_count(p), packets_visible_count(p)
	title := all == 0 ? "Packets" : shown == all ? words_count(all, "packet") : fmt.tprintf("%s of %s", words_number(shown), words_count(all, "packet"))
	text_draw(title, MARGIN, y, TITLE, theme.text, true)

	record_w := quiet_width(is_on ? "Stop" : "Record")
	if clicked, _ := strong_button(id_of("capture", "", int(is_on)), is_on ? "Stop" : "Record", right - record_w, y - CONTROL / 2); clicked {
		if is_on do recording_stop(e)
		else { page.flow = 0; packets_clear(p); recording_start(e) }
		return
	}
	at := right - record_w - APART - text_width("More", NAME) - 14
	more_menu(e, p, at, y_small, is_on)

	networks := id_of("network")
	name := "Any network"
	for n in p.networks do if n.name == p.network do name = network_name_short(n)
	if p.network != "" && name == "Any network" do name = p.network
	at -= APART + text_width(name, NAME) + 14
	if picked := menu_choice(networks); picked > 0 && picked <= len(p.networks) + 1 { packets_network_set(p, picked == 1 ? "" : p.networks[picked - 2].name); return }
	if clicked, r := menu_word(networks, name, at, y_small, !is_on); clicked {
		menu_open(networks, r, true)
		menu_add("Whichever is in use", 1, p.network == "")
		for n, i in p.networks do if n.is_up || n.name == p.network do menu_add(network_detail(n), i + 2, n.name == p.network)
		menu_ready()
	}

	// The filter, and what is wrong with it. That stands beside it and not below, or the list would jump with every
	// half-typed word.
	y = HEAD_TOP + HEADING + NEAR + CONTROL / 2
	kinds := id_of("kind")
	if picked := menu_choice(kinds); picked > 0 {
		if picked <= len(Packet_Kind) do packets_kind_set(p, Packet_Kind(picked - 1))
		else if i := picked - len(Packet_Kind) - 1; i < len(p.counts.kinds) { field_set(&page.filter, fmt.tprintf(`proto == "%s"`, p.counts.kinds[i].name))}
		return
	}
	if clicked, r := menu_word(kinds, PACKET_KINDS[p.kind], MARGIN, y); clicked {
		menu_open(kinds, r)
		for kind in Packet_Kind do menu_add(PACKET_KINDS[kind], int(kind) + 1, kind == p.kind)
		if len(p.counts.kinds) > 0 do menu_add("Seen so far")
		for k, i in p.counts.kinds[:min(8, len(p.counts.kinds))] do menu_add(fmt.tprintf("%s, %d%%, %s", k.name, int(k.share * 100 + 0.5), words_bytes(u64(k.bytes))), len(Packet_Kind) + 1 + i)
		menu_ready()
	}
	left := MARGIN + text_width(PACKET_KINDS[p.kind], NAME) + 14 + NEAR
	problem_w := p.filter_problem == "" ? 0 : min(text_width(p.filter_problem, BODY), width / 2) + NEAR
	id := id_of("packet filter")
	if ui.focused == id do ui.entry = &page.filter
	field_view(id, &page.filter, {left, y - CONTROL / 2, right - left - problem_w, CONTROL}, BODY, "Filter, like tls.sni contains example", ui.focused == id)
	if problem_w > 0 do right_text(text_fit(p.filter_problem, BODY, problem_w - NEAR), right, y, BODY, theme.danger)

	y += CONTROL / 2 + NEAR
	if problem := p.recording_problem != "" ? p.recording_problem : p.problem; problem != "" {
		bottom := paragraph(problem, MARGIN, y, min(MEASURE, width), BODY, theme.danger)
		if page.needs_service && !e.control.is_demo do if clicked, _ := quiet_button(id_of("finish for packets"), "Finish setup", MARGIN + min(MEASURE, width) + NEAR, y - 6); clicked { setup_show(e); e.screen = .Explorer; return }
		y = bottom + NEAR
	}
	if p.is_monitor { y = paragraph(fmt.tprintf("Listening to the air takes %s off Wi-Fi until you stop.", THIS_COMPUTER), MARGIN, y, width, BODY, theme.attention) + NEAR }
	if p.left_out > 0 { y = paragraph(fmt.tprintf("%s came faster than Ice could read them.", words_count(p.left_out, "packet")), MARGIN, y, width, BODY, theme.muted) + NEAR }

	if shown == 0 {
		done, total := packets_progress(p)
		words := all > 0 && done < total ? "Looking through the packets." : all > 0 ? "No packet matches the filter." : is_on ? "Waiting for the first packet." : "Record a network, or open a capture from the More menu."
		text_draw(words, MARGIN, y + APART + BODY_LINE / 2, BODY, theme.muted)
		return
	}
	view := Rect{0, y, gfx.size.x, gfx.size.y - y}
	content := NEAR + f32(shown) * CONTROL + SECTION
	limit := max(0, content - view.h)
	// Whoever is at the end stays there while more come.
	if is_on && page.scroll.target >= page.limit_before - 1 do page.scroll.at, page.scroll.target = limit, limit
	page.limit_before = limit
	scroll_begin(&page.scroll, view, content)
	first := max(0, int((page.scroll.at - NEAR) / CONTROL))
	for i := first; i < shown; i += 1 {
		top := y + NEAR + f32(i) * CONTROL - page.scroll.at
		if top > gfx.size.y do break
		row := packets_visible_row(p, i)
		if row == nil do break
		if packet_row_view(p, row, MARGIN, top, width) {
			packets_select(p, row)
			page.is_open, page.says_all, page.layer, page.one_scroll = true, false, -1, {}
			page.changes += 1
			ui.again = true
			return
		}
	}
}

@(private = "file")
packet_row_view :: proc(p: ^Packets, row: ^Packet_Row, x, y, width: f32) -> bool {
	cells := make([dynamic]Cell, 0, 5, context.temp_allocator)
	append(&cells, Cell{words_short_duration(row.since), CELL, BODY, theme.muted})
	if p.has_programs do append(&cells, Cell{row.summary.program, APP_CELL, BODY, theme.text})
	append(&cells, Cell{row.summary.from, FROM_CELL, BODY, theme.muted}, Cell{fmt.tprintf("to %s", row.summary.to), TO_CELL, BODY, theme.muted}, Cell{row.summary.kind, CELL, BODY, theme.muted})
	return inside_row(id_of("packet", "", int(row.number)), cells[:], words_packet(&row.layers, row.bytes), BODY, words_bytes(u64(row.size)), theme.muted, x, y, width, words_color = row.summary.is_damaged ? theme.danger : theme.text)
}

@(private = "file")
more_menu :: proc(e: ^Explorer, p: ^Packets, x, y: f32, is_on: bool) {
	page := &e.packets
	id := id_of("more packets")
	filter := field_text(&page.filter)
	has_radio := false
	for n in p.networks do if n.name == p.network && n.can_monitor do has_radio = true
	if clicked, r := menu_word(id, "More", x, y); clicked {
		menu_open(id, r, true)
		menu_add("Open a capture…", int(More.Open))
		if packets_count(p) > 0 do menu_add("Save all packets…", int(More.Save))
		if packets_visible_count(p) != packets_count(p) do menu_add("Save the filtered packets…", int(More.Save_Shown))
		menu_add("The list")
		if is_on || p.is_paused do menu_add(p.is_paused ? "Show new packets again" : "Hold the list still", int(More.Hold))
		menu_add("Clear", int(More.Clear))
		if !is_on {
			menu_add("The next recording")
			menu_add("Include traffic meant for other devices", int(More.Others), p.is_promiscuous)
			if filter != "" do menu_add("Record only what matches the filter", int(More.Limit))
			if p.recording_filter != "" do menu_add(fmt.tprintf("Stop limiting to “%s”", text_fit(p.recording_filter, BODY, 220)), int(More.Unlimit))
			if has_radio {
				menu_add("Listen to")
				menu_add(fmt.tprintf("%s’s connection", words_capital(THIS_COMPUTER)), int(More.Near), !p.is_monitor)
				menu_add("The air, every channel", int(More.Every_Channel), p.is_monitor && p.channel == 0)
				for c, i in PACKET_CHANNELS do menu_add(fmt.tprintf("The air, channel %d", c), int(More.Channel) + i, p.is_monitor && p.channel == c)
			}
		}
		menu_ready()
	}
	picked := menu_choice(id)
	if picked <= 0 do return
	switch More(min(picked, int(More.Channel))) {
	case .None:
	case .Open: file_open(.Capture_Open)
	case .Save, .Save_Shown:
		page.saves_visible = More(picked) == .Save_Shown
		file_ask(.Capture_Save, fmt.tprintf("Packets %s.pcap", words_date(explorer_now(e))))
	case .Hold: packets_pause(p, !p.is_paused)
	case .Clear: packets_clear(p)
	case .Others: p.is_promiscuous = !p.is_promiscuous
	case .Limit:
		packets_recording_filter_set(p, filter)
		field_set(&page.filter, "")
	case .Unlimit: packets_recording_filter_set(p, "")
	case .Near: packets_monitor_set(p, false)
	case .Every_Channel: packets_monitor_set(p, true)
	case .Channel: packets_monitor_set(p, true, PACKET_CHANNELS[picked - int(More.Channel)])
	}
	ui.again = true
}

// ── One packet ──

@(private = "file")
one_view :: proc(e: ^Explorer, width: f32) {
	page := &e.packets
	p := packets_of(e)
	view := Rect{0, HEAD_TOP, gfx.size.x, gfx.size.y - HEAD_TOP}
	scroll_begin(&page.one_scroll, view, page.one_height)
	gfx.now.alpha *= fade(id_of("one packet", "", page.changes), true, ENTER, FAST, 0, 0)
	y := view.y + 4 - page.one_scroll.at
	start := y
	column := min(COLUMN, width)
	if page.says_all && p.conversation != nil do y = conversation_view(e, p.conversation, MARGIN, y, column)
	else {
		y = packet_panel(e, p, MARGIN, y, column, &page.layer, "Seen")
		#partial switch _ in p.selected.layers.transport {
		case Tcp_Layer, Udp_Layer:
			y += SECTION
			if clicked, _ := quiet_button(id_of("follow"), "Read the whole conversation", MARGIN, y); clicked && packets_follow(p) != nil {
				page.says_all, page.as_bytes, page.one_scroll = true, false, {}
				page.changes += 1
				ui.again = true
			}
			y += CONTROL
		}
	}
	page.one_height = y - start + SECTION
}

// True when there was something to go back from.
packets_back :: proc(e: ^Explorer) -> bool {
	page := &e.packets
	if e.screen != .Packets || !page.is_open do return false
	if page.says_all do page.says_all = false
	else do page.is_open = false
	page.one_scroll = {}
	page.changes += 1
	ui.again = true
	return true
}

// Keys of the Packets page. True when it took this one.
packets_key :: proc(e: ^Explorer, k: Key_Press) -> bool {
	if e.screen != .Packets do return false
	page := &e.packets
	#partial switch k.key {
	case .Up, .Down:
		if !page.is_open || page.says_all do return false
		packets_select_next(packets_of(e), k.key == .Up ? -1 : 1)
		page.layer, page.one_scroll = -1, {}
		ui.again = true
		return true
	case .Letter:
		if k.command && k.letter == 'f' { page.is_open = false; ui.focused = id_of("packet filter"); ui.again = true; return true }
	}
	return false
}

// One packet, unwrapped layer by layer. Picking a layer lights up the bytes it is made of.
@(private = "file")
packet_panel :: proc(e: ^Explorer, p: ^Packets, x, y, width: f32, layer: ^int, direction: string) -> f32 {
	row := p.selected
	y := title_view(words_packet(&row.layers, row.bytes), x, y, width) + APART
	when_words := row.since > 0 ? fmt.tprintf("%s into the recording", words_duration(row.since)) : "first in the recording"
	text_draw(fmt.tprintf("%s %s, %s", direction, when_words, words_bytes(u64(row.size))), x, y + BODY_LINE / 2, BODY, theme.muted)
	y += BODY_LINE + APART

	sections := packets_sections(p)
	if len(sections) == 0 do return y
	current := len(sections) - 1
	if layer^ >= 0 && layer^ < len(sections) do current = layer^
	else do #reverse for s, i in sections do if s.has_bytes { current = i; break }
	left := y
	for s, i in sections {
		id := id_of("layer", s.id, i)
		lines := text_wrap(s.title, NAME, LAYER_CELL - NEAR)
		h := max(CONTROL, f32(len(lines)) * BODY_LINE + NEAR)
		t := touch(id, {x, left, LAYER_CELL, h}, .Link, true)
		for line, k in lines do text_draw(line, x, left + BODY_LINE / 2 + f32(k) * BODY_LINE, NAME, i == current ? theme.accent : t.hovered ? theme.text : theme.muted)
		left += h
		if t.clicked { layer^ = i; ui.again = true; return y }
	}
	s := sections[current]
	facts := make([]Fact, len(s.fields), context.temp_allocator)
	for f, i in s.fields do facts[i] = {f.name, f.value}
	right := x + LAYER_CELL + APART
	bottom := facts_view(facts, right, y, width - LAYER_CELL - APART, 132) + APART
	bottom = bytes_view(id_of("bytes"), row, s.has_bytes ? s.at : {}, right, bottom, width - LAYER_CELL - APART)
	return max(left, bottom)
}

@(private = "file")
BYTES_ROWS_MAX :: 256

// Offset, bytes, text. The lit range belongs to the chosen layer.
@(private = "file")
bytes_view :: proc(id: Id, row: ^Packet_Row, lit: Packet_Part, x, y, width: f32) -> f32 {
	n := min(hex_row_count(row.bytes), BYTES_ROWS_MAX)
	if n == 0 do return y
	letter := text_width("0", CODE)
	fill_round({x, y, width, f32(n) * CODE_LINE + 2 * NEAR}, CORNER, theme.surface)
	for i in 0 ..< n {
		top := y + NEAR + f32(i) * CODE_LINE
		if !row_is_in_sight(top, CODE_LINE) do continue
		line := hex_row(row.bytes, i)
		middle := top + CODE_LINE / 2.0
		text_draw(fmt.tprintf("%04x", line.offset), x + NEAR, middle, CODE, theme.muted)
		// Bytes of one colour that follow each other are drawn as one.
		for from := 0; from < len(line.bytes); {
			is_lit := is_in(lit, line.offset + from)
			to := from + 1
			for to < len(line.bytes) && is_in(lit, line.offset + to) == is_lit do to += 1
			color := is_lit ? theme.accent : theme.muted
			b := strings.builder_make(context.temp_allocator)
			for v in line.bytes[from:to] do fmt.sbprintf(&b, "%02x ", v)
			text_draw(strings.to_string(b), x + NEAR + letter * f32(6 + from * 3), middle, CODE, color)
			text_draw(ascii_text(line.bytes[from:to]), x + NEAR + letter * f32(6 + 49 + from), middle, CODE, color)
			from = to
		}
	}
	return y + f32(n) * CODE_LINE + 2 * NEAR

	is_in :: proc(p: Packet_Part, at: int) -> bool { return at >= int(p.from) && at < int(p.to) }
}

// Both sides of one conversation, in order.
@(private = "file")
conversation_view :: proc(e: ^Explorer, c: ^Conversation, x, y, width: f32) -> f32 {
	page := &e.packets
	y := title_view(fmt.tprintf("%s and %s", packet_end_text(c.client, c.client_port), packet_end_text(c.server, c.server_port)), x, y, width) + APART
	text_draw(fmt.tprintf("%s, %s sent, %s received", words_count(c.packets, "packet"), words_bytes(u64(c.client_bytes)), words_bytes(u64(c.server_bytes))), x, y + BODY_LINE / 2, BODY, theme.muted, true)
	y += BODY_LINE + APART
	boxes := make([]^Code_Box, len(c.turns), context.temp_allocator)
	for &turn, i in c.turns {
		box, is_new := code_box(e, turn_id(page, &turn, i))
		boxes[i] = box
		if !is_new do continue
		a := virtual.arena_allocator(&box.arena)
		box.text = page.as_bytes ? readable_bytes(turn.bytes[:], a) : readable_conversation(turn.bytes[:], a)
	}
	clicked, r := quiet_button(id_of("copy conversation"), "Copy", x, y)
	if clicked {
		b := strings.builder_make(context.temp_allocator)
		for box, i in boxes do fmt.sbprintf(&b, "%s%s:\n%s", i > 0 ? "\n\n" : "", c.turns[i].is_client ? "Sent" : "Received", box.text.text)
		copy_text(strings.to_string(b))
		say(e, "Copied.")
	}
	if turned, _ := quiet_button(id_of("as bytes", "", int(page.as_bytes)), page.as_bytes ? "Show as text" : "Show as bytes", r.x + r.w + NEAR, y); turned { page.as_bytes = !page.as_bytes; ui.again = true }
	y += CONTROL + APART
	if len(c.turns) == 0 do y = paragraph("These packets only opened and closed the connection. Nothing was said.", x, y, width, BODY, theme.muted)
	for &turn, i in c.turns {
		if i > 0 do y += APART
		text_draw(fmt.tprintf("%s %s", turn.is_client ? "Sent" : "Received", words_bytes(u64(len(turn.bytes)))), x, y + BODY_LINE / 2, NAME, theme.text)
		y = code_view(turn_id(page, &turn, i), boxes[i], x, y + BODY_LINE + TIGHT, width)
	}
	return y

	turn_id :: proc(page: ^Packets_Page, turn: ^Conversation_Turn, i: int) -> Id { return id_of(page.as_bytes ? "turn bytes" : "turn", "", int(turn.number) << 16 ~ i) }
}

// ── Inside a connection ──

packets_inside_view :: proc(e: ^Explorer, p: ^Page, f: ^Flow, x, y, width: f32) -> f32 {
	if e.packets.flow != f.id || e.packets.state == nil do return y
	s := e.packets.state
	y := y + SECTION
	if s.problem != "" {
		y = paragraph(s.problem, x, y, min(MEASURE, width), BODY, theme.muted)
		if e.packets.needs_service && !e.control.is_demo {
			y += NEAR
			if clicked, _ := text_button(id_of("setup for packets"), "Finish setup", x, y + BODY_LINE / 2); clicked do setup_show(e)
			y += BODY_LINE
		}
		y += APART
	}
	n := packets_count(s)
	if n == 0 && s.problem != "" do return y
	text_draw(n == 0 ? "Waiting for the first packet" : words_count(n, "packet"), x, y + BODY_LINE / 2, NAME, theme.text, true)
	y += BODY_LINE + TIGHT
	if n == 0 do return y
	for number := s.last_number - u64(min(n, INSIDE_ROWS_MAX)) + 1; number <= s.last_number; number += 1 {
		row := packets_row(s, number)
		if row == nil do break
		cells := []Cell{{words_short_duration(row.since), CELL, BODY, theme.muted}, {packet_is_received(&row.layers, f) ? "Received" : "Sent", CELL, BODY, theme.muted}}
		if inside_row(id_of("inside packet", "", int(number)), cells, words_packet(&row.layers, row.bytes), BODY, words_bytes(u64(row.size)), theme.muted, x, y, width) {
			packets_select(s, row)
			inside_open(p, 0, number)
			return y
		}
		y += CONTROL
	}
	return y
}

packet_inside_view :: proc(e: ^Explorer, p: ^Page, f: ^Flow, x, y, width: f32) -> f32 {
	s := e.packets.state
	if s == nil || s.selected == nil do return y
	return packet_panel(e, s, x, y, width, &p.layer, packet_is_received(&s.selected.layers, f) ? "Received" : "Sent")
}
