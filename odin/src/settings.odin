package ice

import "core:fmt"
import "core:strconv"
import "core:strings"
import sdl "vendor:sdl3"

// Settings, as a page of the window. The words at the top choose a part of it, the way they choose lines on the first page.

Settings_Tab :: enum u8 { General, Rules, Reading, Notices }
TAB_WORDS := [Settings_Tab]string{.General = "General", .Rules = "Rules", .Reading = "Reading", .Notices = "Notices"}

Settings_Page :: struct {
	tab:        Settings_Tab,
	scroll:     Scroll,
	height:     f32, // of what is in it, from the last frame
	changes:    int, // of the tab, so that each one fades in anew
	port, site: Field,
	shows_certificate: bool,
	copied:     bool,
	// The new rule
	rule_action: Rule_Action,
	rule_direction: Rule_Direction,
	rule_minutes: int,
	rule_app:   ^Program, // owned
	rule_place, rule_port: Field,
}

settings_free :: proc(s: ^Settings_Page) {
	field_free(&s.port); field_free(&s.site); field_free(&s.rule_place); field_free(&s.rule_port)
	if s.rule_app != nil do program_free(s.rule_app)
}

settings_show :: proc(e: ^Explorer, tab: Settings_Tab) {
	if e.settings.tab != tab || e.screen != .Settings {
		e.settings.tab, e.settings.scroll = tab, {}
		e.settings.changes += 1
	}
	e.screen, ui.focused, ui.again = .Settings, 0, true
	place_look(e)
}

SETTINGS_WIDTH :: 640

settings_view :: proc(e: ^Explorer, width: f32) {
	is_here := e.screen == .Settings
	alpha := fade(id_of("settings"), is_here, ENTER, FAST, AFTER, 0)
	if alpha <= 0 do return
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.alpha *= alpha
	s := &e.settings
	x: f32 = MARGIN
	for tab in Settings_Tab {
		clicked, r := text_button(id_of("tab", "", int(tab)), TAB_WORDS[tab], x, HEAD_TOP + HEADING / 2, TITLE, s.tab == tab)
		x += r.w + APART
		if clicked && is_here { settings_show(e, tab); return }
	}
	if !is_here do ui.layer = -1
	defer ui.layer = 0
	view := Rect{0, HEAD_TOP + HEADING + NEAR, gfx.size.x, gfx.size.y - HEAD_TOP - HEADING - NEAR}
	scroll_begin(&s.scroll, view, s.height)
	gfx.now.alpha *= fade(id_of("settings tab", "", s.changes), true, ENTER, FAST, 0, s.changes <= 1 ? 1 : 0)
	rows := Rows{x = MARGIN, y = view.y + NEAR - s.scroll.at, width = min(SETTINGS_WIDTH, width), scroll = &s.scroll, view = view}
	start := rows.y
	switch s.tab {
	case .General: general_rows(e, &rows)
	case .Rules: rule_rows(e, &rows)
	case .Reading: reading_rows(e, &rows)
	case .Notices: notice_rows(e, &rows)
	}
	s.height = rows.y - start + NEAR + SECTION
}

// ── General ──

@(private = "file")
general_rows :: proc(e: ^Explorer, rows: ^Rows) {
	c := e.control
	p := c.prefs

	rows_group(rows, "")
	switch {
	case c.presence == .Unsupported:
		row_view(rows, "Seeing open connections", "Ice looks at the system’s list of connections once a second.")
	case is_setup_unfinished(c):
		w := quiet_width("Finish setup")
		middle := row_view(rows, "Ice doesn’t see everything yet", "Until setup is finished, Ice only sees which connections are open. After it, Ice sees every one from its first packet.", w)
		if clicked, _ := quiet_button(id_of("finish setup"), "Finish setup", rows.x + rows.width - w, middle - CONTROL / 2); clicked { setup_show(e); return }
	case:
		detail := "Keeps recording while Ice is closed."
		if c.status.memory > 0 do detail = fmt.tprintf("Using %d MB, following %s. Keeps recording while Ice is closed.", (c.status.memory + 500_000) / 1_000_000, words_count(c.status.open, "connection"))
		middle := row_view(rows, "Seeing every connection", detail, 24)
		right_text("On", rows.x + rows.width, middle, BODY, theme.muted)
	}

	rows_group(rows, "")
	if switch_row(rows, id_of("login"), "Open Ice when you log in", c.login_problem, login_is_on()) do login_change(e, !login_is_on())
	// On Windows the service sees connections and no packets.
	if can(c, .Block) && ODIN_OS != .Windows && switch_row(rows, id_of("http3 names"), "Names in HTTP/3", "Reads the first packet of each HTTP/3 connection to learn where it goes.", p.reading.names_in_http3) { p.reading.names_in_http3 = !p.reading.names_in_http3; prefs_set(e, p) }

	network_rows(e, rows)
	update_rows(e, rows)

	rows_group(rows, "For other tools")
	{
		id := id_of("agents")
		if agent := menu_choice(id); agent > 0 {
			if program := own_path(); program != "" { copy_text(agent_setup_text(agent - 1, program)); s := &e.settings; s.copied = true; say(e, "Copied.") }
		}
		w := choice_width("Copy setup")
		middle := row_view(rows, "AI agents", "Lets yours ask Ice who talks to whom. It can only read, and what it reads goes to whoever runs its model.", w)
		if clicked, r := choice_button(id, "Copy setup", rows.x + rows.width - w, middle - CONTROL / 2); clicked {
			menu_open(id, r, true)
			for name, i in agent_setup_names() do menu_add(name, i + 1)
			menu_ready()
		}
		if switch_row(rows, id_of("metrics"), "Share numbers on " + THIS_COMPUTER, c.metrics_problem != "" ? c.metrics_problem : "Prometheus metrics at 127.0.0.1:" + METRICS_PORT_TEXT + "/metrics and live connections at /events. Only " + THIS_COMPUTER + " can reach it.", p.serves_metrics) { metrics_change(e, !p.serves_metrics); return }
	}

	rows_group(rows, "If something can’t get online")
	if button_row(rows, id_of("let through"), "Let everything through", "Turns off blocking, reading and recording at once.", "Turn off") do let_everything_through(e)

	rows_group(rows, "")
	if button_row(rows, id_of("feedback"), "Feedback", "Opens an email to " + FEEDBACK_ADDRESS + ".", "Send feedback") do feedback_open(e)

	rows_group(rows, "What Ice keeps")
	if button_row(rows, id_of("clear record"), "Recorded connections", "Rules and settings stay.", "Clear…") do sheet_open(SHEET_CLEAR)
	if c.presence == .Running || c.presence == .Stopped || c.presence == .Old || c.is_trusted || c.is_demo {
		is_problem := c.remove_problem != ""
		if button_row(rows, SHEET_REMOVE_BUTTON, "Remove Ice", is_problem ? c.remove_problem : "The part that watches and the certificate go too. Deleting Ice leaves both behind.", "Remove…", task_is_running(.Remove), true, is_problem ? theme.danger : {}) do sheet_open(SHEET_REMOVE)
	}
}

@(private = "file")
network_rows :: proc(e: ^Explorer, rows: ^Rows) {
	c := e.control
	p := c.prefs
	place := c.place
	rows_group(rows, "Networks")
	words: string
	switch place.kind {
	case .Unknown: words = "Another kind of network"
	case .Cable: words = "Ethernet"
	case .Wifi: words = place.name != "" ? place.name : "Wi-Fi"
	}
	w := min(text_width(words, BODY), rows.width / 2)
	middle := row_view(rows, "Now on", "", w)
	right_text(text_fit(words, BODY, rows.width / 2), rows.x + rows.width, middle, BODY, theme.muted)
	if place.kind == .Wifi && (place.signature != "" || place.name != "") {
		title := place.name != "" ? fmt.tprintf("Trust %s", place.name) : "Trust this Wi-Fi"
		is_trusted := is_place_trusted(c)
		if switch_row(rows, id_of("trust place"), title, place.signature != "" ? "Recognized by its router, so another Wi-Fi with the same name isn’t trusted." : "Ice can’t tell its router, so it goes by the name alone.", is_trusted) do place_trust(e, !is_trusted)
	}
	if !can(c, .Block) do return
	strictness := "Changes the mode under Rules when you join one, and back when you leave."
	if p.held.has_before do strictness = fmt.tprintf("On right now. The mode goes back to “%s” when you leave this network.", MODE_WORDS[p.held.before])
	else if p.is_strict_away && len(p.trusted_networks) == 0 do strictness = "Nothing changes until you trust a network, at home for example."
	if switch_row(rows, id_of("strict"), "Be stricter on Wi-Fi I don’t trust", strictness, p.is_strict_away) { p.is_strict_away = !p.is_strict_away; prefs_set(e, p); place_apply(e) }
	if p.is_strict_away do if mode := choice_row(rows, id_of("strict mode"), "Mode on those networks", "", mode_words(), int(p.mode_away)); mode >= 0 {
		p = c.prefs
		p.mode_away = Firewall_Mode(mode)
		prefs_set(e, p)
		place_apply(e)
	}
}

// The same as in the Mac app.
FEEDBACK_ADDRESS :: "ice@mihaicristian.dev"

// The reader's own mail program, with nothing in it but the subject.
feedback_open :: proc(e: ^Explorer) {
	if may_change_things(e) && !sdl.OpenURL("mailto:" + FEEDBACK_ADDRESS + "?subject=Ice%20feedback") do say(e, "There is no mail program here. The address is " + FEEDBACK_ADDRESS + ".")
}

@(private = "file")
update_rows :: proc(e: ^Explorer, rows: ^Rows) {
	c := e.control
	p := c.prefs
	rows_group(rows, "Updates")
	u := &c.update
	is_newer := u.release.version != ""
	words: string
	switch {
	case task_is_running(.Check_Update): words = "Checking for a newer version…"
	case u.problem != "": words = u.problem
	case is_newer: words = fmt.tprintf("Ice %s is available.", u.release.version)
	case p.update_answered_at > 0: words = fmt.tprintf("You have the latest version. Last checked %s.", words_start(p.update_answered_at, explorer_now(e)))
	case: words = p.looks_for_updates ? "Not checked yet." : "Ice only checks when you ask."
	}
	if button_row(rows, id_of("update"), "Ice " + VERSION, words, is_newer ? "Open the page" : "Check now", task_is_running(.Check_Update)) {
		if is_newer && may_change_things(e) do _ = sdl.OpenURL(strings.clone_to_cstring(u.release.page, context.temp_allocator))
		else do update_check(e)
	}
	if is_newer && u.release.notes != "" do note_row(rows, text_fit(u.release.notes, SMALL, 4 * MEASURE))
	if switch_row(rows, id_of("updates"), "Check for updates automatically", "Looks once a day for a newer version of Ice. Nothing about your traffic is sent.", p.looks_for_updates) { p.looks_for_updates = !p.looks_for_updates; prefs_set(e, p) }
}

// ── Rules ──

@(private = "file")
enum_words :: proc(words: $T/[$E]string) -> []string {
	list := make([dynamic]string, context.temp_allocator)
	for w in words do append(&list, w)
	return list[:]
}

mode_words :: proc() -> []string { return enum_words(MODE_WORDS) }

@(private = "file")
Hosts :: struct { name, url: string }
@(private = "file")
HOSTS := [?]Hosts{
	{"StevenBlack’s hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
	{"Peter Lowe’s list", "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"},
	{"HaGeZi Light", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/light-onlydomains.txt"},
	{"HaGeZi’s harmful sites", "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.mini-onlydomains.txt"},
}
LIST_BYTES_MAX :: 32 * 1024 * 1024

// Why nothing is blocked here, and what can be done about it.
@(private = "file")
cannot_block :: proc(e: ^Explorer, rows: ^Rows, ability: Ability, words: string) {
	c := e.control
	if can(c, ability) do return
	rows_group(rows, "")
	if is_out_of_reach(c, ability) { note_row(rows, words); return }
	w := quiet_width("Finish setup")
	middle := row_view(rows, "Nothing here has an effect yet", "Finish setup first, so that Ice sees connections before they leave.", w)
	if clicked, _ := quiet_button(id_of("setup first"), "Finish setup", rows.x + rows.width - w, middle - CONTROL / 2); clicked do setup_show(e)
}

@(private = "file")
rule_rows :: proc(e: ^Explorer, rows: ^Rows) {
	c := e.control
	p := c.prefs
	now := explorer_now(e)
	cannot_block(e, rows, .Block, CANNOT_BLOCK)
	rows_group(rows, "")
	if mode := choice_row(rows, id_of("mode"), "Mode", MODE_MEANING[p.firewall.mode], mode_words(), int(p.firewall.mode)); mode >= 0 { set_mode(e, Firewall_Mode(mode)); return }

	rows_group(rows, "Your rules")
	right := rows.x + rows.width
	new_w := quiet_width("New rule…")
	if clicked, _ := quiet_button(SHEET_RULE_BUTTON, "New rule…", right - new_w, rows.y - BODY_LINE - TIGHT - 6); clicked { rule_sheet_open(e); return }
	rows.y += TIGHT
	if len(p.firewall.rules) == 0 do note_row(rows, "None yet. The quickest way to make one is Block, on any connection.")
	remove_w := quiet_width("Remove")
	for &r, i in p.firewall.rules {
		is_quiet := !r.is_on || rule_is_over(&r, now)
		more := len(p.firewall.rules) > 1
		control := remove_w + NEAR + SWITCH_WIDTH + (more ? NEAR + 2 * CONTROL : 0)
		middle := row_view(rows, r.name, rule_words(&r, now), control, {}, is_quiet ? theme.muted : {})
		id := id_of("rule", "", int(r.id))
		if switch_view(id, right, middle, r.is_on) { rule_turn(e, r.id, !r.is_on); return }
		if clicked, _ := quiet_button(id_of("remove rule", "", int(r.id)), "Remove", right - SWITCH_WIDTH - NEAR - remove_w, middle - CONTROL / 2); clicked { rule_remove(e, r.id); return }
		if more {
			at := right - control
			if icon_button(id_of("rule up", "", int(r.id)), .Up, at, middle, i > 0) { rule_move(e, r.id, -1); return }
			if icon_button(id_of("rule down", "", int(r.id)), .Down, at + CONTROL, middle, i < len(p.firewall.rules) - 1) { rule_move(e, r.id, 1); return }
		}
	}
	if len(p.firewall.rules) > 1 do note_row(rows, "The first one that fits decides.")
	when ODIN_OS == .Windows do note_row(rows, "Windows only knows addresses. Ice blocks a site by the lookups that lead to it, so the first connection after one can get through for a moment, and an app that hides its lookups isn’t held back. Rules about an app hold for all of it.")

	rows_group(rows, "Lists")
	for kind in List_Kind {
		action := choice_row(rows, id_of("list", "", int(kind)), LIST_WORDS[kind], words_count(list_count(kind, p.firewall.own_sites), "site"), enum_words(LIST_ACTION_WORDS), int(p.firewall.lists[kind]))
		if action >= 0 { set_list_action(e, kind, List_Action(action)); return }
	}
	id := id_of("add list")
	switch picked := menu_choice(id); picked {
	case 0:
	case 1:
		raw := sdl.GetClipboardText()
		if raw != nil {
			list_take(e, "what was copied", string(cstring(raw)))
			sdl.free(rawptr(raw))
		}
		return
	case 2: file_open(.List); return
	case 3: own_list_empty(e); return
	case:
		h := HOSTS[picked - 10]
		list_take_web(e, h.name, h.url)
		return
	}
	w := choice_width("Add to your list")
	is_busy := task_is_running(.Take_List)
	middle := row_view(rows, "Add to your list", c.list_problem != "" ? c.list_problem : "Ice only downloads a list when you ask.", w)
	if is_busy do spinner_view(right - 8, middle)
	else if clicked, r := choice_button(id, "Add to your list", right - w, middle - CONTROL / 2); clicked {
		menu_open(id, r, true)
		menu_add("What was copied", 1)
		menu_add("From a file…", 2)
		menu_add("Download")
		for h, i in HOSTS do menu_add(h.name, 10 + i)
		if len(p.firewall.own_sites) > 0 { menu_add("Your list"); menu_add("Empty it", 3) }
		menu_ready()
	}
}

// ── Reading ──

@(private = "file")
reading_rows :: proc(e: ^Explorer, rows: ^Rows) {
	c := e.control
	p := c.prefs
	r := &p.reading
	s := &e.settings
	right := rows.x + rows.width
	cannot_block(e, rows, .Read, CANNOT_READ)
	rows_group(rows, "")
	if switch_row(rows, id_of("reads"), "Read encrypted connections", c.reading_problem != "" ? c.reading_problem : "Only for what is listed here, only on " + THIS_COMPUTER + ". Turn it on for an app from any of its connections.", r.is_on) { r.is_on = !r.is_on; prefs_set(e, p); return }
	if !READS_HERE && switch_row(rows, id_of("http3"), "Read HTTP/3 as HTTP/2", "Ice can’t read HTTP/3. With this, what is listed here uses HTTP/2 instead. Everything else goes on as it is.", r.turns_http3) { r.turns_http3 = !r.turns_http3; prefs_set(e, p); return }
	when READS_HERE do note_row(rows, "Only works for apps that follow Windows’ proxy setting, as browsers do, and only while Ice is open. Ice changes that setting while it reads, and puts it back.")
	if c.is_trusted {
		middle := row_view(rows, "Certificate", "Made on " + THIS_COMPUTER + " and never leaves it.", 60)
		right_text("Trusted", right, middle, BODY, theme.muted)
	} else if button_row(rows, id_of("trust"), "Certificate", "Reading needs a certificate that " + THIS_COMPUTER + " trusts. It is made here and never leaves.", "Trust…", task_is_running(.Trust)) {
		trust_begin(e)
	}
	if len(c.authority.certificate) > 0 {
		if button_row(rows, id_of("certificate shows"), "Certificate details", "", s.shows_certificate ? "Hide" : "Show") do s.shows_certificate = !s.shows_certificate
		if s.shows_certificate {
			print := authority_fingerprint(c.authority)
			if button_row(rows, id_of("certificate copy"), "Fingerprint", strings.concatenate({print[:len(print) / 2 + 1], "\n", print[len(print) / 2 + 1:]}, context.temp_allocator), "Copy") { copy_text(print); say(e, "Copied.") }
			if button_row(rows, id_of("certificate save"), "As a file", "For apps with a list of certificates of their own, as Firefox has.", "Save as PEM…") do file_save("IceLocalInspectionCA.pem", transmute([]u8)authority_pem(c.authority.certificate, context.temp_allocator))
			if !c.is_trusted && button_row(rows, id_of("certificate again"), "Trusted already?", "", "Check again") do trust_done(e, "")
		}
	}

	rows_group(rows, "Ice reads")
	n := 0
	for list, k in ([3][]string{r.bundle_ids, r.paths, r.sites}) do for text in list {
		n += 1
		if button_row(rows, id_of("reads one", text, k), k == 1 ? file_name(text) : text, k == 1 ? text : "", "Remove") { read_list_change(e, Read_List(k), text, false); return }
	}
	if n == 0 do note_row(rows, "Nothing")

	rows_group(rows, "Ports Ice reads")
	note_row(rows, "Ice reads only connections to these ports, and only for what is listed above.")
	add_w := quiet_width("Add")
	{
		port, is_number := strconv.parse_uint(trimmed(&s.port), 10)
		is_fine := is_number && port > 0 && port <= 65_535
		id := id_of("add port")
		middle := row_view(rows, "Add a port", "", ENTRY_WIDTH + NEAR + add_w)
		done := entry_view(id, &s.port, right - add_w - NEAR - ENTRY_WIDTH, middle - CONTROL / 2, "9443")
		clicked, _ := quiet_button(id_of("add port now"), "Add", right - add_w, middle - CONTROL / 2, is_fine)
		if (done || clicked) && is_fine { read_port_change(e, u16(port), true); field_set(&s.port, ""); return }
	}
	ports := read_ports(c)
	for port in ports do if button_row(rows, id_of("port", "", int(port)), fmt.tprintf("%d", port), "", "Remove", false, len(ports) > 1) { read_port_change(e, port, false); return }

	rows_group(rows, "Ice never reads")
	note_row(rows, "These check the certificate themselves and would stop working, or are nobody’s business.")
	{
		site := trimmed(&s.site)
		middle := row_view(rows, "Add a site", "", ENTRY_WIDTH + NEAR + add_w)
		done := entry_view(id_of("add site"), &s.site, right - add_w - NEAR - ENTRY_WIDTH, middle - CONTROL / 2, "bank.example.com")
		clicked, _ := quiet_button(id_of("add site now"), "Add", right - add_w, middle - CONTROL / 2, site != "")
		if (done || clicked) && site != "" { read_list_change(e, .Except, site, true); field_set(&s.site, ""); return }
	}
	for site in r.except do if button_row(rows, id_of("except", site), site, "", "Remove") { read_list_change(e, .Except, site, false); return }
	if button_row(rows, id_of("restore"), "The original list", "Brings back the ports and sites that Ice began with.", "Restore") {
		fresh := reading_default()
		r.except, r.ports = fresh.except, fresh.ports
		prefs_set(e, p)
	}
}

// ── Notices ──

NOTICE_WORDS := [Notice_Level]string{.Everything = "Everything to look at", .Serious = "Only serious things", .Nothing = "Nothing"}
NOTICE_MEANING := [Notice_Level]string{
	.Everything = "Whatever puts the exclamation mark on Ice’s icon. The same about one app at most once a week, serious things once a day.",
	.Serious = "A harmful site, a swapped program, a secret leaving " + THIS_COMPUTER + ". The same about one app at most once a day.",
	.Nothing = "Only the exclamation mark on Ice’s icon tells you.",
}

notice_level :: proc(p: Preferences) -> Notice_Level { return !p.notifies ? .Nothing : p.only_serious ? .Serious : .Everything }

@(private = "file")
notice_rows :: proc(e: ^Explorer, rows: ^Rows) {
	c := e.control
	p := c.prefs
	rows_group(rows, "")
	level := notice_level(p)
	if picked := choice_row(rows, id_of("notify"), "Notify me about", NOTICE_MEANING[level], enum_words(NOTICE_WORDS), int(level)); picked >= 0 {
		p.notifies, p.only_serious = Notice_Level(picked) != .Nothing, Notice_Level(picked) == .Serious
		prefs_set(e, p)
		return
	}
	if switch_row(rows, id_of("vpn"), "Traffic outside your VPN", "Points out what goes around the VPN while it is on.", p.reading.tells_about_vpn) { p.reading.tells_about_vpn = !p.reading.tells_about_vpn; prefs_set(e, p); return }

	rows_group(rows, "You said these are fine")
	muted := store_muted(e.store)
	if len(muted) == 0 do note_row(rows, "Nothing")
	for m in muted do if button_row(rows, id_of("muted", m.app, int(m.flag)), m.name, words_reason(m.flag), "Point it out again") { store_mute(e.store, m.flag, m.app, false); ui.again = true; return }

	rows_group(rows, "Files Ice watches for changes")
	if len(p.pins) == 0 do note_row(rows, "None. Choose “Watch this file” where a connection started.")
	for pin in p.pins do if button_row(rows, id_of("pin", pin.path), pin.name, pin.path, "Stop") { pin_remove(e, pin.path); return }

	rows_group(rows, "")
	if button_row(rows, id_of("normal"), "Everything seen so far", "Ice stops marking these places as first visits.", "This is normal") do learn_everything(e)
}

// ── Sheets ──

SHEET_CLEAR :: Id(0x1ce0001)
SHEET_REMOVE :: Id(0x1ce0002)
SHEET_RULE :: Id(0x1ce0005)
SHEET_REMOVE_BUTTON :: Id(0x1ce0004)
SHEET_RULE_BUTTON :: Id(0x1ce0003)
SHEET_WIDTH :: 460

sheets_view :: proc(e: ^Explorer) {
	if confirm_view(SHEET_CLEAR, "Clear every recorded connection?", "This can’t be undone.", "Clear") do record_forget(e)
	if confirm_view(SHEET_REMOVE, "Remove Ice from " + THIS_COMPUTER + "?", "Nothing is watched or blocked after that. Your rules and the record are deleted too. The system asks for permission, maybe more than once.", "Remove") do remove_begin(e)
	rule_sheet_view(e)
}

@(private = "file")
confirm_view :: proc(id: Id, title, detail, action: string) -> (is_sure: bool) {
	lines := text_wrap(detail, BODY, SHEET_WIDTH - 2 * APART)
	r, kept, is_shown := sheet_begin(id, SHEET_WIDTH, 3 * APART + BODY_LINE + NEAR + f32(len(lines)) * BODY_LINE + CONTROL)
	if !is_shown do return
	defer sheet_end(kept)
	text_draw(title, r.x + APART, r.y + APART + BODY_LINE / 2, NAME, theme.text)
	paragraph(detail, r.x + APART, r.y + APART + BODY_LINE + NEAR, r.w - 2 * APART, BODY, theme.muted)
	y := r.y + r.h - APART - CONTROL
	w := quiet_width(action)
	is_sure, _ = strong_button(id_of("sure", "", int(id)), action, r.x + r.w - APART - w, y)
	cancel, _ := quiet_button(id_of("cancel", "", int(id)), "Cancel", r.x + r.w - APART - w - NEAR - quiet_width("Cancel"), y)
	if is_sure || cancel do sheet_close()
	return
}

RULE_MINUTES := [?]int{0, 15, 60, 1_440}
RULE_MINUTES_WORDS := []string{"Always", "15 minutes", "An hour", "A day"}
APPS_IN_MENU :: 14

rule_sheet_open :: proc(e: ^Explorer) {
	s := &e.settings
	s.rule_action, s.rule_direction, s.rule_minutes = .Block, .Out, 0
	field_set(&s.rule_place, ""); field_set(&s.rule_port, "")
	if s.rule_app != nil { program_free(s.rule_app); s.rule_app = nil }
	sheet_open(SHEET_RULE)
}

@(private = "file")
rule_sheet_view :: proc(e: ^Explorer) {
	r, kept, is_shown := sheet_begin(SHEET_RULE, SHEET_WIDTH, 2 * APART + 6 * (CONTROL + 2 * ROW_PAD) + NEAR + CONTROL)
	if !is_shown do return
	defer sheet_end(kept)
	s := &e.settings
	rows := Rows{x = r.x + APART, y = r.y + NEAR, width = r.w - 2 * APART}
	right := rows.x + rows.width
	if to := choice_row(&rows, id_of("rule action"), "Do what", "", {RULE_ACTION_WORDS[.Block], RULE_ACTION_WORDS[.Allow], RULE_ACTION_WORDS[.Tell]}, s.rule_action == .Block ? 0 : s.rule_action == .Allow ? 1 : 2); to >= 0 do s.rule_action = to == 0 ? .Block : to == 1 ? .Allow : .Tell
	{
		id := id_of("rule app")
		apps := make([dynamic]^Program, context.temp_allocator)
		oldest := max(0, len(e.store.flows) - 2_000)
		for i := len(e.store.flows) - 1; i >= oldest && len(apps) < APPS_IN_MENU; i -= 1 {
			p := e.store.flows[i].program
			is_new := p.path != "" && !p.is_system
			for a in apps do if app_of(a).id == app_of(p).id do is_new = false
			if is_new do append(&apps, p)
		}
		if picked := menu_choice(id); picked > 0 {
			if s.rule_app != nil do program_free(s.rule_app)
			s.rule_app = picked > 1 && picked - 2 < len(apps) ? program_clone(apps[picked - 2]) : nil
		}
		label := s.rule_app == nil ? "Any app" : text_fit(app_of(s.rule_app).name, NAME, 220)
		w := choice_width(label)
		middle := row_view(&rows, "App", "", w)
		if clicked, b := choice_button(id, label, right - w, middle - CONTROL / 2); clicked {
			menu_open(id, b, true)
			menu_add("Any app", 1, s.rule_app == nil)
			if len(apps) > 0 do menu_add("Seen lately")
			for a, i in apps do menu_add(app_of(a).name, i + 2, s.rule_app != nil && app_of(a).id == app_of(s.rule_app).id)
			menu_ready()
		}
	}
	for k in 0 ..< 2 {
		middle := row_view(&rows, k == 0 ? "Site or address" : "Port", "", ENTRY_WIDTH)
		entry_view(id_of("rule entry", "", k), k == 0 ? &s.rule_place : &s.rule_port, right - ENTRY_WIDTH, middle - CONTROL / 2, k == 0 ? "*.example.com or 198.51.100.0/24" : "Any")
	}
	if to := choice_row(&rows, id_of("rule direction"), "Direction", "", enum_words(RULE_DIRECTION_WORDS), int(s.rule_direction)); to >= 0 do s.rule_direction = Rule_Direction(to)
	if to := choice_row(&rows, id_of("rule minutes"), "For how long", "", RULE_MINUTES_WORDS, s.rule_minutes); to >= 0 do s.rule_minutes = to

	place, port_text := trimmed(&s.rule_place), trimmed(&s.rule_port)
	port, is_number := strconv.parse_uint(port_text, 10)
	problem := port_text != "" && (!is_number || port == 0 || port > 65_535) ? "A port is a number up to 65535." : ""
	is_empty := s.rule_app == nil && place == "" && port_text == ""
	y := r.y + r.h - APART - CONTROL
	w := quiet_width("Add rule")
	if problem != "" do text_draw(problem, rows.x, y + CONTROL / 2, BODY, theme.attention)
	added, _ := strong_button(id_of("rule add"), "Add rule", right - w, y, !is_empty && problem == "")
	cancel, _ := quiet_button(id_of("rule cancel"), "Cancel", right - w - NEAR - quiet_width("Cancel"), y)
	if cancel { sheet_close(); return }
	if !(added || sheet_enter()) || is_empty || problem != "" do return
	verb := s.rule_action == .Block ? "Block" : s.rule_action == .Allow ? "Allow" : "Point out"
	what := make([dynamic]string, context.temp_allocator)
	if s.rule_app != nil do append(&what, app_of(s.rule_app).name)
	if place != "" do append(&what, place)
	if port_text != "" do append(&what, fmt.tprintf("port %d", port))
	rule := Rule{name = fmt.tprintf("%s %s", verb, strings.join(what[:], ", ", context.temp_allocator)), action = s.rule_action, direction = s.rule_direction, port = u16(port)}
	bare, _, _ := strings.partition(place, "/")
	if _, is_address := address_parse(bare); is_address do rule.address = place
	else do rule.site = place
	if minutes := RULE_MINUTES[s.rule_minutes]; minutes > 0 do rule.expires_at = explorer_now(e) + f64(minutes) * 60
	if s.rule_app != nil do rule_concern(&rule, s.rule_app)
	rule_add(e, rule)
	sheet_close()
}

@(private = "file")
metrics_change :: proc(e: ^Explorer, is_on: bool) {
	if !may_change_things(e) do return
	problem := metrics_serve(e, is_on)
	text_set(&e.control.metrics_problem, problem)
	p := e.control.prefs
	p.serves_metrics = is_on && problem == ""
	prefs_set(e, p)
}
