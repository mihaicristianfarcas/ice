package ice

import "core:fmt"
import "core:mem/virtual"
import "core:strings"
import "core:testing"

@(private = "file")
H :: 3_600.0
@(private = "file")
NOON :: 1_800_014_400.0 // a whole hour

@(private = "file")
flow_to :: proc(id: u64, host: string, started: Moment, out, inn: u64) -> ^Flow {
	f := flow_make(id, started)
	delete(f.host)
	f.host, f.out, f.inn, f.state = strings.clone(host), out, inn, .Closed
	f.last_moved, f.ended = started + 1, started + 1
	return f
}

@(private = "file")
older_make :: proc(until: Moment, pairs: ..Older_Pair) -> ^Older {
	o := new(Older)
	_ = virtual.arena_init_growing(&o.arena)
	a := virtual.arena_allocator(&o.arena)
	o.until, o.reach = until, strings.clone("Last week", a)
	list := make([dynamic]Older_Pair, a)
	for p in pairs {
		p := p
		hours := make([]Older_Hour, len(p.hours), a)
		copy(hours, p.hours)
		p.hours = hours
		append(&list, p)
	}
	o.pairs = list[:]
	return o
}

@(test)
what_had_to_go_still_counts_and_nothing_counts_twice :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	until := NOON - 10 * H
	store_apply(s, flow_to(1, "example.com", until + H, 100, 900))
	// It began before that, so its hour already has it. It can still be opened.
	store_apply(s, flow_to(2, "example.com", until - 0.5 * H, 7, 7))
	app, site := app_of(s.flows[0].program), site_of(s.flows[0])
	key := program_app_key(s.flows[0].program)
	other := Site_Party{"site:older.example", "older.example"}
	o := older_make(until,
		{app, key, site, "example.com", {{until - 2 * H, 10, 20, 3, 1}, {until - H, 7, 7, 1, 0}, {until, 999, 999, 9, 9}}},
		{app, key, other, "www.older.example", {{until - 50 * H, 1, 1, 2, 0}, {until - 400 * H, 5, 5, 5, 0}}})
	defer older_free(o)

	b := board_make(s, {span = .Week, now = NOON, older = o})
	defer board_free(b)
	if !testing.expect_value(t, len(b.lines), 1) do return
	line := b.lines[0]
	testing.expect(t, line.bytes == 1_000 + 30 + 14 + 2 && line.sent == 100 + 10 + 7 + 1, fmt.tprint(line.bytes, line.sent))
	testing.expect(t, line.connections == 1 + 3 + 1 + 2 && line.blocked == 1 && line.others == 1, fmt.tprint(line.connections, line.blocked, line.others))
	testing.expect(t, b.bytes == line.bytes && b.connections == line.connections && b.sites == 2 && b.apps == 1)
	testing.expect(t, b.start <= until - 50 * H && b.start > until - 60 * H, "it covers what there is")

	inside := board_make(s, {span = .Week, now = NOON, older = o, scope = {.App, app.id}})
	defer board_free(inside)
	if !testing.expect_value(t, len(inside.lines), 2) do return
	_, opens_one := inside.lines[0].opens.(u64)
	testing.expect(t, opens_one, "a connection that is left can be opened")
	past, is_scope := inside.lines[1].opens.(Scope)
	testing.expect(t, is_scope && past.kind == .Pair && inside.lines[1].host == "www.older.example")

	pair := board_make(s, {span = .Week, now = NOON, older = o, scope = past})
	defer board_free(pair)
	testing.expect(t, len(pair.lines) == 1 && pair.lines[0].connections == 2 && pair.lines[0].opens == nil && pair.connections == 2)

	found := board_make(s, {span = .Week, now = NOON, older = o, search = "older"})
	defer board_free(found)
	testing.expect(t, len(found.lines) == 1 && found.lines[0].site.id == other.id)

	day := board_make(s, {span = .Day, now = NOON})
	defer board_free(day)
	testing.expect(t, day.connections == 2, "without totals every connection counts")
}

@(test)
the_totals_of_a_week_tell_what_is_new :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	store_apply(s, flow_to(1, "example.com", NOON - H, 1, 1))
	store_apply(s, flow_to(2, "new.example", NOON - H, 1, 1))
	o := older_make(0)
	defer older_free(o)
	o.knows = true
	o.known.allocator = virtual.arena_allocator(&o.arena)
	o.known[strings.clone(known_key(program_app_key(s.flows[0].program), site_of(s.flows[0]).id), o.known.allocator)] = true
	b := board_make(s, {span = .Week, now = NOON, older = o, scope = {.App, app_of(s.flows[0].program).id}})
	defer board_free(b)
	if !testing.expect_value(t, len(b.lines), 2) do return
	for line in b.lines do testing.expect_value(t, line.is_new, line.host == "new.example")
}

@(test)
the_hours_come_from_the_record_under_each_program_and_place :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	path := strings.concatenate({folder, RECORD_FILE}, context.temp_allocator)
	db, _, problem := database_open(path)
	testing.expect_value(t, problem, "")
	defer database_close(db)
	flows := [?]^Flow{flow_to(1, "example.com", NOON - 30 * H, 5, 6), flow_to(2, "example.com", NOON - 29.5 * H, 5, 6), flow_to(3, "example.com", NOON - 3 * H, 1, 1), flow_to(4, "other.example", NOON - 30 * H, 2, 2), flow_to(5, "example.com", NOON - 80 * H, 1, 1)}
	rows := make([]Database_Row, len(flows), context.temp_allocator)
	for f, i in flows do rows[i] = database_row(f)
	testing.expect(t, database_save(db, rows))
	for row in rows do database_row_free(row)
	defer for f in flows do flow_discard(f)

	o := older_read(db, NOON - 40 * H, NOON - 2 * H, "Last week")
	defer older_free(o)
	if !testing.expect_value(t, len(o.pairs), 2) do return
	for p in o.pairs {
		if p.destination == "other.example" { testing.expect(t, len(p.hours) == 1 && p.hours[0].out == 2); continue }
		testing.expect(t, p.site.name == "example.com" && len(p.hours) == 2 && p.hours[0].at == NOON - 30 * H && p.hours[0].out == 10 && p.hours[1].at == NOON - 3 * H, fmt.tprint(p))
	}
	testing.expect(t, o.knows && older_knows(o, o.pairs[0].app_key, "site:example.com", "") && !older_knows(o, o.pairs[0].app_key, "site:other.example", ""))
	nothing := older_read(db, NOON - 40 * H, 0, "Last week")
	defer older_free(nothing)
	testing.expect(t, len(nothing.pairs) == 0 && nothing.knows)
}

@(test)
the_past_is_told_in_a_sentence :: proc(t: ^testing.T) {
	// In whatever time zone this runs, noon of a day is far from midnight.
	noon := NOON - f64(local_time(NOON).tm_hour - 12) * H
	line := Line{app = {name = "curl"}, site = {"site:example.com", "example.com"}, host = "example.com", connections = 2, first = noon - 2 * H, last = noon - H}
	testing.expect_value(t, older_sentence(&line, noon + 4 * H), "curl reached example.com twice today between 10:00 and 12:00.")
	line.blocked, line.connections = 1, 5
	testing.expect_value(t, older_sentence(&line, noon + 26 * H), "curl reached example.com 5 times yesterday between 10:00 and 12:00. Ice blocked it once.")
	line.blocked = 5
	testing.expect(t, strings.has_prefix(older_sentence(&line, noon + 26 * H), "curl tried to reach example.com 5 times"))
	line.blocked, line.connections, line.last = 0, 1, noon + 48 * H
	said := older_sentence(&line, noon + 48.5 * H)
	testing.expect(t, strings.has_prefix(said, "curl was connected to example.com between 10:00 on ") && strings.has_suffix(said, " and now."), said)
	line.site, line.connections = LOOKUPS_SITE, 3
	testing.expect(t, strings.has_prefix(older_sentence(&line, noon + 48.5 * H), "curl looked up names 3 times"))
}
