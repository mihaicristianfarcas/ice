package ice

import "base:runtime"
import "core:fmt"
import "core:slice"
import "core:strings"

// What somebody asks the record. The database picks and adds up, so that a day of connections doesn't have to be in memory.
// What comes back lives in the temporary allocator, unless it says otherwise.

Flow_Order :: enum u8 { Newest, Total, Sent, Received }

Database_Choice :: struct {
	from, to:     Moment,
	apps:         []string, // App_Party ids. nil: every one
	sites:        []string, // Site_Party ids
	search:       string, // beginnings of words
	is_blocked:   bool,
	is_flagged:   bool,
	no_lookups:   bool,
	began_there:  bool, // and not only went on in that time
	order:        Flow_Order,
	limit:        int, // 0: everything Ice keeps
}

ALL_TIME :: Database_Choice{from = 0, to = 1e11}

// What one program moved to and from one place. By the hour, `first` and `last` are the beginnings of hours.
Total :: struct {
	first, last: Moment,
	app_key:     string,
	app:         App_Party,
	path:        string,
	destination: string,
	site:        Site_Party,
	country:     string,
	out, inn:    u64,
	connections: int, // that began then. None for an hour that only carried on what was already open
	blocked:     int,
}

@(private = "file")
matching :: proc(db: ^Database, c: Database_Choice, values: ^[dynamic]Sqlite_Value) -> string {
	b := strings.builder_make(context.temp_allocator)
	append(values, c.to, c.from)
	strings.write_string(&b, " FROM flows f LEFT JOIN places l ON l.id = f.place WHERE f.started <= ?1 AND ")
	strings.write_string(&b, c.began_there ? "f.started >= ?2" : "f.last >= ?2")
	marks :: proc(b: ^strings.Builder, values: ^[dynamic]Sqlite_Value, ids: []string) {
		for id, i in ids {
			append(values, id)
			fmt.sbprintf(b, i == 0 ? "?%d" : ", ?%d", len(values))
		}
	}
	if c.apps != nil {
		strings.write_string(&b, " AND f.program IN (SELECT id FROM programs WHERE app_id IN (")
		marks(&b, values, c.apps)
		strings.write_string(&b, "))")
	}
	if c.sites != nil {
		strings.write_string(&b, " AND l.site_id IN (")
		marks(&b, values, c.sites)
		strings.write_byte(&b, ')')
	}
	if c.is_blocked do strings.write_string(&b, " AND f.is_blocked = 1")
	if c.is_flagged do strings.write_string(&b, " AND f.kind = 3")
	if c.no_lookups do strings.write_string(&b, " AND l.site_id IS NOT 'lookups'")
	if words := strings.fields(c.search, context.temp_allocator); len(words) > 0 {
		if db.has_index {
			// "github curl" is asked for as "github"* "curl"*, so nothing in it means anything else to SQLite.
			query := strings.builder_make(context.temp_allocator)
			for word in words {
				clean, _ := strings.remove_all(word, "\"", context.temp_allocator)
				fmt.sbprintf(&query, "\"%s\"* ", clean)
			}
			append(values, strings.to_string(query))
			fmt.sbprintf(&b, " AND f.id IN (SELECT rowid FROM words WHERE words MATCH ?%d)", len(values))
		} else {
			strings.write_string(&b, " AND f.id IN (SELECT rowid FROM plain_words WHERE 1")
			for word in words {
				append(values, strings.to_lower(word, context.temp_allocator))
				fmt.sbprintf(&b, " AND instr(words, ?%d) > 0", len(values))
			}
			strings.write_byte(&b, ')')
		}
	}
	return strings.to_string(b)
}

// Every connection that was there at some time between the two moments, also those that began before. With `wants`, only
// those it wants: the first `limit` of them come back, and `total` says how many there would have been.
database_flows :: proc(db: ^Database, choice: Database_Choice, data: rawptr = nil, wants: proc(f: ^Flow, data: rawptr) -> bool = nil, allocator := context.temp_allocator) -> (flows: [dynamic]^Flow, total: int) {
	flows.allocator = allocator
	values := make([dynamic]Sqlite_Value, context.temp_allocator)
	order: string
	switch choice.order {
	case .Newest: order = "f.started DESC, f.id DESC"
	case .Total: order = "f.bytes_out + f.bytes_in DESC, f.started DESC"
	case .Sent: order = "f.bytes_out DESC, f.started DESC"
	case .Received: order = "f.bytes_in DESC, f.started DESC"
	}
	most := choice.limit > 0 ? choice.limit : 1_000_000
	sql := strings.concatenate({"SELECT f.payload, EXISTS (SELECT 1 FROM contents WHERE flow = f.id)", matching(db, choice, &values), " ORDER BY ", order, " LIMIT "}, context.temp_allocator)
	answer := database_ask(db, fmt.tprintf("%s%d;", sql, wants == nil ? most : 1_000_000), values[:])
	for database_next(&answer) {
		f := database_flow(answer.row, 0, allocator) or_continue
		f.is_abridged = sqlite_whole(answer.row, 1) != 0
		if wants != nil && !wants(f, data) { flow_let_go(f, allocator); continue }
		total += 1
		if len(flows) < most do append(&flows, f)
		else do flow_let_go(f, allocator)
	}
	return
}

@(private = "file")
flow_let_go :: proc(f: ^Flow, allocator := context.allocator) {
	if allocator.procedure == context.temp_allocator.procedure do return
	wire_free(f, allocator)
	free(f, allocator)
}

database_count :: proc(db: ^Database, choice: Database_Choice) -> int {
	values := make([dynamic]Sqlite_Value, context.temp_allocator)
	sql := strings.concatenate({"SELECT count(*)", matching(db, choice, &values), ";"}, context.temp_allocator)
	return int(database_whole(db, sql, ..values[:]))
}

// How much each program moved to and from each place on the connections that were there between the two moments, whole ones.
database_totals_of :: proc(db: ^Database, choice: Database_Choice) -> []Total {
	values := make([dynamic]Sqlite_Value, context.temp_allocator)
	return totals(db, strings.concatenate({
		"SELECT t.first, t.last, p.app_key, p.app_id, p.name, p.is_system, p.path, w.destination, w.site_id, w.site_name, w.country, t.sent, t.got, t.n, t.blocked FROM (",
		"SELECT f.program AS program, f.place AS place, min(f.started) AS first, max(f.last) AS last, sum(f.bytes_out) AS sent, sum(f.bytes_in) AS got, count(*) AS n, sum(f.is_blocked) AS blocked",
		matching(db, choice, &values), " GROUP BY f.program, f.place) t JOIN programs p ON p.id = t.program JOIN places w ON w.id = t.place;",
	}, context.temp_allocator), values[:])
}

// The same from the totals of the hours, which go back much further: one row for each program and place, in whole hours.
database_totals :: proc(db: ^Database, from, to: Moment) -> []Total {
	return totals(db, `SELECT t.first, t.last, p.app_key, p.app_id, p.name, p.is_system, p.path, w.destination, w.site_id, w.site_name, w.country, t.sent, t.got, t.n, t.blocked FROM (
		SELECT program, place, min(hour) AS first, max(hour) AS last, sum(bytes_out) AS sent, sum(bytes_in) AS got, sum(connections) AS n, sum(blocked) AS blocked
		FROM hourly_totals WHERE hour >= ?1 AND hour < ?2 AND (bytes_out > 0 OR bytes_in > 0 OR connections > 0) GROUP BY program, place
		) t JOIN programs p ON p.id = t.program JOIN places w ON w.id = t.place;`, {hour_of(from), to})
}

// Hour by hour, the newest first, and what moved most first in each.
database_hours :: proc(db: ^Database, since: Moment, limit: int) -> []Total {
	return totals(db, `SELECT t.hour, t.hour, p.app_key, p.app_id, p.name, p.is_system, p.path, w.destination, w.site_id, w.site_name, w.country, t.bytes_out, t.bytes_in, t.connections, t.blocked
		FROM hourly_totals t JOIN programs p ON p.id = t.program JOIN places w ON w.id = t.place
		WHERE t.hour >= ?1 AND (t.bytes_out > 0 OR t.bytes_in > 0 OR t.connections > 0) ORDER BY t.hour DESC, t.bytes_in + t.bytes_out DESC LIMIT ?2;`, {hour_of(since), i64(limit)})
}

// The hours from `from` until just before `to`, under each program and place. In that allocator.
database_older :: proc(db: ^Database, from, to: Moment, limit: int, allocator := context.allocator) -> []Older_Pair {
	pairs := make([dynamic]Older_Pair, allocator)
	hours := make([dynamic]Older_Hour, context.temp_allocator)
	settle :: proc(pairs: ^[dynamic]Older_Pair, hours: ^[dynamic]Older_Hour, allocator: runtime.Allocator) {
		if len(pairs) > 0 do pairs[len(pairs) - 1].hours = slice.clone(hours[:], allocator)
		clear(hours)
	}
	program, place := i64(-1), i64(-1)
	answer := database_ask(db, `SELECT t.program, t.place, t.hour, t.bytes_out, t.bytes_in, t.connections, t.blocked, p.app_key, p.app_id, p.name, p.is_system, w.destination, w.site_id, w.site_name
		FROM hourly_totals t JOIN programs p ON p.id = t.program JOIN places w ON w.id = t.place
		WHERE t.hour >= ?1 AND t.hour < ?2 AND (t.bytes_out > 0 OR t.bytes_in > 0 OR t.connections > 0) ORDER BY t.program, t.place, t.hour LIMIT ?3;`, {hour_of(from), to, i64(limit)})
	for database_next(&answer) {
		row := answer.row
		if one, other := sqlite_whole(row, 0), sqlite_whole(row, 1); one != program || other != place {
			settle(&pairs, &hours, allocator)
			program, place = one, other
			append(&pairs, Older_Pair {
				app = {strings.clone(sqlite_text(row, 8), allocator), strings.clone(sqlite_text(row, 9), allocator), sqlite_whole(row, 10) != 0, nil},
				app_key = strings.clone(sqlite_text(row, 7), allocator), destination = strings.clone(sqlite_text(row, 11), allocator),
				site = {strings.clone(sqlite_text(row, 12), allocator), strings.clone(sqlite_text(row, 13), allocator)},
			})
		}
		append(&hours, Older_Hour{sqlite_real(row, 2), u64(max(0, sqlite_whole(row, 3))), u64(max(0, sqlite_whole(row, 4))), int(sqlite_whole(row, 5)), int(sqlite_whole(row, 6))})
	}
	settle(&pairs, &hours, allocator)
	return pairs[:]
}

@(private = "file")
totals :: proc(db: ^Database, sql: string, values: []Sqlite_Value) -> []Total {
	list := make([dynamic]Total, context.temp_allocator)
	answer := database_ask(db, sql, values)
	text :: proc(a: Database_Answer, at: i32) -> string { return strings.clone(sqlite_text(a.row, at), context.temp_allocator) }
	for database_next(&answer) do append(&list, Total {
		first = sqlite_real(answer.row, 0), last = sqlite_real(answer.row, 1), app_key = text(answer, 2),
		app = {text(answer, 3), text(answer, 4), sqlite_whole(answer.row, 5) != 0, nil}, path = text(answer, 6), destination = text(answer, 7),
		site = {text(answer, 8), text(answer, 9)}, country = text(answer, 10), out = u64(max(0, sqlite_whole(answer.row, 11))), inn = u64(max(0, sqlite_whole(answer.row, 12))),
		connections = int(sqlite_whole(answer.row, 13)), blocked = int(sqlite_whole(answer.row, 14)),
	})
	return list[:]
}

// Everything that was there before a moment, as "program|site", from the totals. False until they cover a full day: on the
// first morning everything would be new, which says nothing.
database_known_before :: proc(db: ^Database, start: Moment) -> (known: map[string]bool, ok: bool) {
	cutoff := f64(hour_of(start))
	oldest := cutoff
	known.allocator = context.temp_allocator
	for t in database_totals(db, 0, cutoff) {
		oldest = min(oldest, t.first)
		if t.site.id == LOOKUPS_SITE.id do continue
		known[known_key(t.app_key, t.site.id)] = true
		// An address counts by itself too, in case its owner was named differently at the time.
		if _, is_address := address_parse(t.destination); is_address do known[known_key(t.app_key, strings.concatenate({"ip:", t.destination}, context.temp_allocator))] = true
	}
	return known, cutoff - oldest >= 86_400
}

known_key :: proc(app_key, site_id: string) -> string { return strings.concatenate({app_key, "|", site_id}, context.temp_allocator) }

// ── Finding things by name ──

// A connection's number, as it is shown: every digit of it, so no two are ever taken for each other.
flow_id_text :: proc(id: u64) -> string { return fmt.tprintf("%013X", id) }

// The connections whose number begins like this. Two are enough to know that it isn't clear which one is meant.
database_flows_from_text :: proc(db: ^Database, digits: string) -> []^Flow {
	list := make([dynamic]^Flow, context.temp_allocator)
	low: u64
	for c in transmute([]u8)digits do low = low << 4 | u64(max(0, hex_digit(c)))
	shift := uint(4 * max(0, 13 - len(digits)))
	first, last := low << shift, low << shift | (1 << shift - 1)
	if last > u64(max(i64)) do return nil
	answer := database_ask(db, "SELECT payload, EXISTS (SELECT 1 FROM contents WHERE flow = flows.id) FROM flows WHERE id >= ?1 AND id <= ?2 LIMIT 2;", {i64(first), i64(last)})
	for database_next(&answer) {
		f := database_flow(answer.row, 0) or_continue
		f.is_abridged = sqlite_whole(answer.row, 1) != 0
		append(&list, f)
	}
	return list[:]
}

// How many pieces of what was said on it are here: requests, or parts of a conversation.
database_count_contents :: proc(db: ^Database, id: u64) -> int { return int(database_whole(db, "SELECT count(*) FROM contents WHERE flow = ?1;", i64(id))) }

Known_App :: struct { app: App_Party, path, key: string }

// Everybody who was online between two moments, as far as the totals go back.
database_apps :: proc(db: ^Database, from: Moment = 0, to: Moment = 1e11) -> []Known_App {
	list := make([dynamic]Known_App, context.temp_allocator)
	answer := database_ask(db, "SELECT app_id, name, is_system, path, app_key FROM programs WHERE id IN (SELECT program FROM hourly_totals WHERE hour >= ?1 AND hour <= ?2) ORDER BY id;", {hour_of(from), to})
	text :: proc(a: Database_Answer, at: i32) -> string { return strings.clone(sqlite_text(a.row, at), context.temp_allocator) }
	for database_next(&answer) do append(&list, Known_App{{text(answer, 0), text(answer, 1), sqlite_whole(answer.row, 2) != 0, nil}, text(answer, 3), text(answer, 4)})
	return list[:]
}

database_sites :: proc(db: ^Database) -> []Site_Party {
	list := make([dynamic]Site_Party, context.temp_allocator)
	answer := database_ask(db, "SELECT DISTINCT site_id, site_name FROM places;", nil)
	for database_next(&answer) do append(&list, Site_Party{strings.clone(sqlite_text(answer.row, 0), context.temp_allocator), strings.clone(sqlite_text(answer.row, 1), context.temp_allocator)})
	return list[:]
}

Database_Extent :: struct {
	connections: int,
	first, last: Moment, // 0 when there is nothing
	totals_since: Moment, // the first hour with a total
}

database_extent :: proc(db: ^Database) -> (e: Database_Extent) {
	answer := database_ask(db, "SELECT count(*), min(started), max(last), (SELECT min(hour) FROM hourly_totals) FROM flows;", nil)
	for database_next(&answer) do e = {int(sqlite_whole(answer.row, 0)), sqlite_real(answer.row, 1), sqlite_real(answer.row, 2), sqlite_real(answer.row, 3)}
	return
}
