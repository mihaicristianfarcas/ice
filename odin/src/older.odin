package ice

import "core:fmt"
import "core:math"
import "core:mem/virtual"
import "core:strconv"
import "core:strings"

// Ice keeps a limited number of connections. On a busy computer they don't reach back a week, and then the totals of the
// hours before say how much went where. What can still be opened are the connections that are left.
//
// Up to `until` only the totals count, and from there on only the connections, so nothing counts twice.

OLDER_ROWS_MAX :: 200_000
OLDER_AGAIN :: 60 // seconds, while the lines reach back this far

Older_Hour :: struct { at: Moment, out, inn: u64, connections, blocked: int }

// One program and one place.
Older_Pair :: struct {
	app:         App_Party,
	app_key:     string,
	site:        Site_Party,
	destination: string,
	hours:       []Older_Hour,
}

Older :: struct {
	arena: virtual.Arena, // everything below
	reach: string, // what it was read for
	until: Moment, // the beginning of an hour. 0: every connection is still here
	pairs: []Older_Pair,
	known: map[string]bool, // who went where before that, see `known_key`
	knows: bool, // it goes back far enough to tell what is new
}

older_free :: proc(o: ^Older) {
	if o == nil do return
	virtual.arena_destroy(&o.arena)
	free(o)
}

// Which stretch of time the lines ask for. "" when that is so short that the connections are enough.
@(private = "file")
older_reach :: proc(e: ^Explorer) -> string {
	if m := mark_of(e); m != nil do return explorer_now(e) - m.at < 3_600 ? "" : m.name
	return e.span == .Day || e.span == .Week ? SPAN_LABEL[e.span] : ""
}

older_of :: proc(e: ^Explorer) -> ^Older { return e.older != nil && e.older.reach != "" && e.older.reach == older_reach(e) ? e.older : nil }

// Reads it again when the lines reach further back, or some time has passed. Never on this thread: it can be a lot.
older_refresh :: proc(e: ^Explorer) {
	reach := older_reach(e)
	r := &app.record
	if reach == "" || r.path == "" || e.control == nil || e.control.is_demo do return
	if older_of(e) != nil && ui.now < e.older_due || task_is_running(.Read_Older) do return
	now := explorer_now(e)
	m := mark_of(e)
	since := m != nil ? max(m.at, now - SPAN_LENGTH[.Week]) : now - SPAN_LENGTH[e.span]
	kept := max(e.store.kept_since, record_kept_since(r))
	until := kept > since ? hour_of(kept) + 3_600 : 0
	e.older_due = ui.now + OLDER_AGAIN
	task_start(.Read_Older, proc(t: ^Task) {
		since, _, rest := strings.partition(t.name, " ")
		until, _, reach := strings.partition(rest, " ")
		from, _ := strconv.parse_i64(since)
		to, _ := strconv.parse_i64(until)
		db, _, problem := database_open(t.input, true)
		if problem != "" do return
		defer database_close(db)
		t.older = older_read(db, f64(from), f64(to), reach)
	}, r.path, fmt.tprintf("%d %d %s", hour_of(since), i64(until), reach))
}

older_read :: proc(db: ^Database, since, until: Moment, reach: string) -> ^Older {
	o := new(Older)
	_ = virtual.arena_init_growing(&o.arena, 64 * 1024)
	kept := virtual.arena_allocator(&o.arena)
	o.reach, o.until = strings.clone(reach, kept), until
	if until > since do o.pairs = database_older(db, since, until, OLDER_ROWS_MAX, kept)
	known, knows := database_known_before(db, since)
	o.knows = knows
	o.known.allocator = kept
	if knows do for key in known do o.known[strings.clone(key, kept)] = true
	return o
}

older_knows :: proc(o: ^Older, app_key, site, destination: string) -> bool {
	return o.known[known_key(app_key, site)] || o.known[known_key(app_key, strings.concatenate({"ip:", destination}, context.temp_allocator))]
}

// ── In words ──

// "curl reached example.com twice on Friday between 14:00 and 16:00."
older_sentence :: proc(line: ^Line, now: Moment) -> string {
	times :: proc(n: int) -> string { return n == 1 ? "once" : n == 2 ? "twice" : fmt.tprintf("%s times", words_number(n)) }
	place := line.host
	if (line.site.id == "lan" || line.site.id == "tailnet" || line.site.id == "here") && line.host == line.site.name do place = strings.concatenate({strings.to_lower(place[:1], context.temp_allocator), place[1:]}, context.temp_allocator)
	is_all_blocked := line.blocked > 0 && line.blocked >= line.connections
	// One connection that went on for days, or that began before this span did.
	is_one_long := !is_all_blocked && (line.connections == 0 || line.connections == 1 && !is_same_day(line.first, line.last))
	did: string
	switch {
	case line.site.id == LOOKUPS_SITE.id: did = fmt.tprintf("looked up names %s", times(line.connections))
	case is_one_long: did = fmt.tprintf("was connected to %s", place)
	case: did = fmt.tprintf("%s %s %s", is_all_blocked ? "tried to reach" : "reached", place, times(line.connections))
	}
	ending := is_all_blocked ? line.blocked == 1 ? " Ice blocked it." : " Ice blocked it every time." : line.blocked > 0 ? fmt.tprintf(" Ice blocked it %s.", times(line.blocked)) : ""
	return fmt.tprintf("%s %s %s.%s", line.app.name, did, older_when(line.first, line.last, now), ending)
}

@(private = "file")
older_when :: proc(first, last, now: Moment) -> string {
	day :: proc(m, now: Moment) -> string {
		if is_same_day(m, now) do return "today"
		if is_same_day(m, now - 86_400) do return "yesterday"
		return fmt.tprintf(local_time(m).tm_wday == local_time(now).tm_wday ? "last %s" : "on %s", words_day(m))
	}
	hour :: proc(m: Moment) -> string { clock := words_clock(m, false); return clock == "00:00" ? "midnight" : clock }
	// A total covers its whole hour, and the current hour isn't over.
	end := math.floor(last / 3_600) * 3_600 + 3_600
	if is_same_day(first, last) do return fmt.tprintf("%s between %s and %s", day(first, now), hour(first), end > now ? "now" : hour(end))
	return fmt.tprintf("between %s %s and %s", hour(first), day(first, now), end > now ? "now" : fmt.tprintf("%s %s", hour(end), day(last, now)))
}
