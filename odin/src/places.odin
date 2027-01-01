package ice

import "core:slice"
import "core:strings"

// A stricter mode on Wi-Fi that the reader doesn't trust, and what they had before once it is left. It only ever undoes what
// it did itself.

PLACE_EVERY :: 15 // seconds. None of the three systems tells Ice in the same way that the network changed, and looking is cheap

place_look :: proc(e: ^Explorer) {
	c := e.control
	c.place_at = ui.now
	fresh := c.is_demo ? Network_Place{.Wifi, "Home", "demo"} : network_place()
	if wire_equal(fresh, c.place) do return
	is_same := fresh.kind == c.place.kind && fresh.signature == c.place.signature
	copied := wire_copy(fresh)
	wire_free(&c.place)
	c.place = copied
	if !is_same do place_apply(e)
	ui.again = true
}

is_place_trusted :: proc(c: ^Control) -> bool { return network_is_trusted(c.prefs.trusted_networks, c.place) }

place_trust :: proc(e: ^Explorer, is_trusted: bool) {
	p := e.control.prefs
	p.trusted_networks = is_trusted ? network_trust(p.trusted_networks, e.control.place) : network_untrust(p.trusted_networks, e.control.place)
	prefs_set(e, p)
	place_apply(e)
}

place_apply :: proc(e: ^Explorer) {
	c := e.control
	p := c.prefs
	trust := Network_Trust{p.is_strict_away, p.trusted_networks, p.mode_away, wire_copy(p.held)}
	defer wire_free(&trust.held)
	next, changes := network_change(&trust, c.place, p.firewall.mode)
	if !changes && wire_equal(trust.held, p.held) do return
	p.held, p.firewall.mode = trust.held, next
	prefs_set(e, p)
}

// ── Files that are fine until they change ──

pin_of :: proc(c: ^Control, path: string) -> ^Pin {
	for &p in c.prefs.pins do if p.path == path do return &p
	return nil
}

pin_add :: proc(e: ^Explorer, program: ^Program) {
	p := e.control.prefs
	pins := make([]Pin, len(p.pins) + 1, context.temp_allocator)
	copy(pins, p.pins)
	pins[len(p.pins)] = {program.path, app_of(program).name, program.sha256, explorer_now(e), ""}
	p.pins = pins
	prefs_set(e, p)
	e.store.judges_again = true
}

pin_remove :: proc(e: ^Explorer, path: string) {
	p := e.control.prefs
	kept := make([dynamic]Pin, context.temp_allocator)
	for q in p.pins do if q.path != path do append(&kept, q)
	p.pins = kept[:]
	prefs_set(e, p)
	e.store.judges_again = true
}

// ── What was said to be fine ──

Muted :: struct { flag: Flag, app, name: string }

store_muted :: proc(s: ^Store) -> []Muted {
	list := make([dynamic]Muted, context.temp_allocator)
	for key in s.muted {
		code, _, id := strings.partition(key, "|")
		m := Muted{app = id, name = id == SYSTEM_ID ? OS_NAME : file_name(strings.trim_prefix(id, "name:"))}
		when ODIN_OS == .Darwin do m.name = strings.trim_suffix(m.name, ".app")
		for f in Flag do if flag_code(f) == code { m.flag = f; append(&list, m) }
	}
	slice.sort_by(list[:], proc(a, b: Muted) -> bool { return a.name != b.name ? a.name < b.name : a.flag < b.flag })
	return list[:]
}

// ── A newer Ice ──

Update :: struct { release: Release, problem: string } // owned

update_check :: proc(e: ^Explorer) {
	p := e.control.prefs
	p.update_checked_at = explorer_now(e)
	prefs_set(e, p)
	task_start(.Check_Update, proc(t: ^Task) {
		answer := update_ask()
		found := make([dynamic]u8)
		wire_put(&found, answer.release)
		t.bytes, t.problem = found[:], strings.clone(answer.problem)
		wire_free(&answer)
	})
}

update_checked :: proc(e: ^Explorer, t: ^Task) {
	u := &e.control.update
	wire_free(u)
	u^ = {}
	u.problem = strings.clone(t.problem)
	if t.problem != "" do return
	u.release, _ = wire_take(Release, t.bytes)
	p := e.control.prefs
	p.update_answered_at = explorer_now(e)
	prefs_set(e, p)
}

// What time brings, looked at when a frame or an event comes by anyway.
control_tick :: proc(e: ^Explorer) {
	c := e.control
	asks_tidy(e)
	sight_tick(e, clock_seconds())
	if ui.now - c.place_at >= PLACE_EVERY && (c.prefs.is_strict_away || e.screen == .Settings) do place_look(e)
	if !c.is_demo && c.prefs.is_set_up {
		p, now := c.prefs, explorer_now(e)
		if update_begin(&p, now) do prefs_set(e, p)
		else if due := update_due_at(p, now); due > 0 && due <= now do update_check(e)
	}
	missing, stopped := is_setup_unfinished(c), c.prefs.reading.is_on && !(READS_HERE ? reading_here_is_on() || !reading_has_targets(c.prefs.reading) : c.has_welcome && .Read in c.can)
	if missing != c.told_missing || stopped != c.told_stopped {
		c.told_missing, c.told_stopped = missing, stopped
		record_set_state(&app.record, missing, stopped)
	}
	notices_tick(e)
}
