package ice

import "core:c/libc"
import "core:fmt"
import "core:math"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:time/datetime"

// Answers questions about what Ice recorded, for whoever isn't the window: somebody in a terminal, and an agent on their
// behalf.
//
// It can only read. The record is opened that way, so no question changes a rule, a setting or the record, whoever talked the
// agent into asking. It is open for one question and no longer, so an agent that is idle for days holds nothing. Everything
// in an answer lives in the temporary allocator.

// ── What can be asked ──

Inquiry_Show :: enum u8 { All, To_Look_At, New, Blocked } // New: pairs of an app and a site that weren't there before
INQUIRY_SHOW := [Inquiry_Show]string{.All = "all", .To_Look_At = "to_look_at", .New = "new", .Blocked = "blocked"}
INQUIRY_ORDER := [Flow_Order]string{.Newest = "newest", .Total = "total", .Sent = "sent", .Received = "received"}

Inquiry :: struct {
	since:         Moment,
	until:         Moment, // 0: now
	app, site:     string, // "" for all of them
	search:        string,
	show:          Inquiry_Show,
	order:         Flow_Order,
	shows_lookups: bool,
	limit:         int,
}

INQUIRY_LIMIT :: 30
INQUIRY_LIMIT_MAX :: 200 // enough to see everything that matters, and still short enough to be read

// Why there is no answer, in words that say what to ask instead. After `Unclear` the question itself has to change.
Refusal :: union { Unclear, No_Answer }
Unclear :: distinct string
No_Answer :: distinct string

refusal_text :: proc(r: Refusal) -> string {
	switch why in r {
	case Unclear: return string(why)
	case No_Answer: return string(why)
	}
	return ""
}

@(private = "file")
unclear :: proc(format: string, args: ..any) -> Refusal { return Unclear(fmt.tprintf(format, ..args)) }
@(private = "file")
no_answer :: proc(format: string, args: ..any) -> Refusal { return No_Answer(fmt.tprintf(format, ..args)) }

// "15m", "24h", "7d" or "2w" back from now, or a moment: "2026-12-30", "2026-12-30T14:05", with a time zone or without.
// Anything else is a mistake and not a day: an answer about another time than the one asked for would be wrong.
inquiry_moment :: proc(text: string, now: Moment) -> (at: Moment, refusal: Refusal) {
	text := strings.trim_space(text)
	if m, ok := moment_before(text, now); ok do return m, nil
	if m, ok := moment_written(text); ok do return m, nil
	return 0, unclear("“%s” isn’t a time. Use 15m, 24h, 7d or 2w for how far back, or a moment such as 2026-12-30T14:05.", words_cut(text, 40))
}

@(private = "file")
digits_taken :: proc(rest: ^string, least, most: int) -> (digits: string, ok: bool) {
	n := 0
	for n < len(rest) && n < most && rest[n] >= '0' && rest[n] <= '9' do n += 1
	digits = rest[:n]
	rest^ = rest[n:]
	return digits, n >= least
}

@(private = "file")
number_taken :: proc(rest: ^string, digits: int, before: u8 = 0) -> (n: int, ok: bool) {
	if before != 0 {
		if rest^ == "" || rest[0] != before do return
		rest^ = rest[1:]
	}
	text := digits_taken(rest, digits, digits) or_return
	return strconv.parse_int(text, 10)
}

@(private = "file")
moment_before :: proc(text: string, now: Moment) -> (at: Moment, ok: bool) {
	rest := text
	digits_taken(&rest, 1, 6) or_return
	if strings.has_prefix(rest, ".") {
		rest = rest[1:]
		digits_taken(&rest, 1, 3) or_return
	}
	count := strconv.parse_f64(text[:len(text) - len(rest)]) or_return
	unit: f64
	switch strings.trim_left_space(rest) {
	case "s", "S": unit = 1
	case "m", "M": unit = 60
	case "h", "H": unit = 3_600
	case "d", "D": unit = 86_400
	case "w", "W": unit = 604_800
	case: return
	}
	return now - count * unit, true
}

@(private = "file")
moment_written :: proc(text: string) -> (at: Moment, ok: bool) {
	rest := text
	year := number_taken(&rest, 4) or_return
	month := number_taken(&rest, 2, '-') or_return
	day := number_taken(&rest, 2, '-') or_return
	ordinal, wrong := datetime.components_to_ordinal(year, month, day)
	if wrong != .None do return
	hour, minute, second := 0, 0, 0
	if rest != "" {
		if rest[0] != 'T' && rest[0] != ' ' do return
		hour = number_taken(&rest, 2, rest[0]) or_return
		minute = number_taken(&rest, 2, ':') or_return
		if strings.has_prefix(rest, ":") {
			second = number_taken(&rest, 2, ':') or_return
			if strings.has_prefix(rest, ".") {
				rest = rest[1:]
				digits_taken(&rest, 1, len(rest)) or_return
			}
		}
		if hour > 23 || minute > 59 || second > 59 do return
		rest = strings.trim_left_space(rest)
	}
	at = f64(ordinal - DAY_OF_1970) * 86_400 + f64(hour * 3_600 + minute * 60 + second)
	switch {
	case rest == "Z": return at, true
	case rest != "":
		sign := rest[0]
		if sign != '+' && sign != '-' do return 0, false
		hours := number_taken(&rest, 2, sign) or_return
		minutes := number_taken(&rest, 2, strings.has_prefix(rest, ":") ? ':' : 0) or_return
		if rest != "" || hours > 18 || minutes > 59 do return 0, false
		ahead := f64(hours * 3_600 + minutes * 60)
		return sign == '+' ? at - ahead : at + ahead, true
	case year < 1971: return at, true // Windows knows no local time before 1970, and it is too long ago in any case
	}
	here := libc.tm{tm_year = i32(year - 1_900), tm_mon = i32(month - 1), tm_mday = i32(day), tm_hour = i32(hour), tm_min = i32(minute), tm_sec = i32(second), tm_isdst = -1}
	local := libc.mktime(&here)
	return f64(local), local != -1
}

// Whether it can be answered at all.
@(private = "file")
check :: proc(q: Inquiry, now: Moment) -> Refusal {
	if q.since >= now do return Unclear("“since” is in the future.")
	if q.until != 0 && q.until <= q.since do return Unclear("“until” has to be later than “since”.")
	if q.since < now - DATABASE_DAYS * 86_400 - 60 do return unclear("Ice keeps %d days. Ask for less.", DATABASE_DAYS)
	if q.limit < 1 || q.limit > INQUIRY_LIMIT_MAX do return unclear("The limit has to be between 1 and %d.", INQUIRY_LIMIT_MAX)
	return nil
}

// ── Opening the record ──

// Whether an Ice is writing to the record right now. Without that, a quiet hour can't be told from an hour nobody recorded.
Recorder :: struct { is: enum u8 { Unknown, Stopped, Running }, since: Moment }

Record_Reader :: struct {
	path:           string,
	shows_contents: bool, // what was said. Off unless whoever starts the program turns it on: an answer to an agent goes to whoever runs its model
	recorder:       Maybe(Recorder), // nil: look for it
	now:            Moment, // 0: the clock. Something else only in tests
}

@(private = "file")
Opened :: struct {
	db:         ^Database,
	store:      ^Store, // empty, except for what the reader of the window called fine
	folder:     string,
	recorder:   Recorder,
	is_missing: bool, // Ice runs, but its service doesn't
	now:        Moment,
}

@(private = "file")
clock_of :: proc(r: Record_Reader) -> Moment { return r.now != 0 ? r.now : now_moment() }

@(private = "file")
open :: proc(r: Record_Reader) -> (o: Opened, refusal: Refusal) {
	db, err, problem := database_open(r.path, true)
	if err != .None do return {}, No_Answer(problem)
	o.db, o.now = db, clock_of(r)
	o.folder = r.path[:strings.last_index_any(r.path, ODIN_OS == .Windows ? "/\\" : "/") + 1]
	o.store = store_make(context.temp_allocator)
	_ = settings_read(o.folder, o.store)
	o.is_missing, _ = database_take(bool, db, SERVICE_MISSING)
	if known, is_known := r.recorder.?; is_known do o.recorder = known
	else do switch lock_state(strings.concatenate({o.folder, "lock"}, context.temp_allocator)) {
	case .Unknown:
	case .Free: o.recorder.is = .Stopped
	case .Taken:
		o.recorder.is = .Running
		o.recorder.since, _ = database_take(Moment, db, RUNNING_SINCE)
	}
	return
}

// As the window has it. A connection that was open when Ice was last quit isn't any more, whatever became of it.
@(private = "file")
tidy :: proc(o: ^Opened, f: ^Flow) {
	if len(o.store.muted) > 0 && f.flags != {} {
		app := app_of(f.program).id
		for flag in f.flags do if store_is_muted(o.store, flag, app) do f.flags -= {flag}
	}
	if f.state != .Active || o.recorder.is == .Unknown || o.recorder.is == .Running && f.last_moved >= o.recorder.since do return
	f.state = .Closed
}

// What there may be to look at, whoever it belongs to. Who is to blame for a warning can be somebody who wasn't asked about.
@(private = "file")
flagged_flows :: proc(o: ^Opened, from, to: Moment) -> []^Flow {
	flows, _ := database_flows(o.db, {from = from, to = to, is_flagged = true})
	for f in flows do tidy(o, f)
	return flows[:]
}

// Something went wrong on the way, so half of an answer isn't given out for all of it.
@(private = "file")
trouble :: proc(o: ^Opened) -> Refusal {
	if o.db.err == .None do return nil
	_, problem := database_take_error(o.db)
	return No_Answer(problem)
}

@(private = "file")
recorder_notes :: proc(r: Recorder, last: Moment, is_missing: bool, now: Moment, notes: ^[dynamic]string) {
	if r.is != .Stopped {
		if is_missing do append(notes, "Ice’s service isn’t running, so Ice misses connections and can’t block them. The window of Ice says what to do.")
		return
	}
	text := "Ice isn’t running, so nothing is seen now."
	append(notes, last > 0 ? fmt.tprintf("%s The last thing it saw was at %s.", text, words_moment(last, now)) : text)
}

// Silence only means something when somebody listened.
@(private = "file")
notes_for :: proc(o: ^Opened, asked_end: Moment) -> [dynamic]string {
	notes := make([dynamic]string, context.temp_allocator)
	last := database_extent(o.db).last
	if o.recorder.is != .Stopped || last > 0 && last < asked_end do recorder_notes(o.recorder, last, o.is_missing, o.now, &notes)
	return notes
}

// ── Who is meant ──

@(private = "file")
Asked :: struct {
	app:         App_Party, // id "": every one
	site:        Site_Party,
	apps, sites: []string, // for the record. nil: every one
}

@(private = "file")
asked_for :: proc(o: ^Opened, q: Inquiry, from, to: Moment) -> (a: Asked, refusal: Refusal) {
	if q.app != "" {
		a.app = find_app(o.db, q.app, from, to) or_return
		apps := make([dynamic]string, context.temp_allocator)
		// One that nobody has, so that a list is never empty: that would mean every one.
		append(&apps, a.app.id)
		if a.app.id == SYSTEM_ID do for p in database_apps(o.db) do if p.app.is_system do append(&apps, p.app.id)
		a.apps = apps[:]
	}
	if q.site != "" {
		a.site = find_site(o.db, q.site) or_return
		a.sites = slice.clone([]string{a.site.id}, context.temp_allocator)
	}
	return
}

@(private = "file")
SIMILAR_MAX :: 10

@(private = "file")
similar_names :: proc(names: []string) -> string {
	sorted := slice.clone(names, context.temp_allocator)
	slice.sort(sorted)
	return strings.join(slice.unique(sorted)[:min(SIMILAR_MAX, len(slice.unique(sorted)))], ", ", context.temp_allocator)
}

@(private = "file")
instead :: proc(names: []string) -> string { return len(names) == 0 ? "" : fmt.tprintf(" Similar: %s.", similar_names(names)) }

@(private = "file")
lower :: proc(s: string) -> string { return strings.to_lower(s, context.temp_allocator) }

@(private = "file")
find_app :: proc(db: ^Database, name: string, from, to: Moment) -> (app: App_Party, refusal: Refusal) {
	context.allocator = context.temp_allocator
	wanted := lower(strings.trim_space(name))
	if wanted == lower(OS_NAME) || wanted == SYSTEM_ID do return {SYSTEM_ID, OS_NAME, true, nil}, nil
	add :: proc(list: ^[dynamic]App_Party, app: App_Party) {
		for a in list do if a.id == app.id do return
		append(list, app)
	}
	// Who was online in that time comes first. An older copy of the same program doesn't get in the way.
	everybody := database_apps(db)
	for programs in ([2][]Known_App{database_apps(db, from, to), everybody}) {
		same, alike: [dynamic]App_Party
		for p in programs {
			if p.app.id == name do return p.app, nil
			if lower(p.app.name) == wanted || lower(app_path(p.app)) == wanted || lower(p.path) == wanted || lower(p.key) == wanted do add(&same, p.app)
			else if wanted != "" && strings.contains(lower(p.app.name), wanted) do add(&alike, p.app)
		}
		if len(same) == 1 do return same[0], nil
		if len(same) == 0 && len(alike) == 1 do return alike[0], nil
		names: [dynamic]string
		for a in same do append(&names, a.id)
		if len(same) == 0 do for a in alike do append(&names, a.name)
		if len(names) > 0 {
			some := len(same) > 0 ? strings.join(names[:min(SIMILAR_MAX, len(names))], ", ") : similar_names(names[:])
			return {}, no_answer("“%s” fits several programs. Ask again with one of these: %s", words_cut(name, 80), some)
		}
	}
	names: [dynamic]string
	for p in everybody do if p.app.name != "" && strings.contains(wanted, lower(p.app.name)) do append(&names, p.app.name)
	return {}, no_answer("No program called “%s” was online.%s", words_cut(name, 80), instead(names[:]))
}

// Where a name or an address leads, as a site.
@(private = "file")
site_called :: proc(name: string) -> Site_Party {
	f := Flow{host = name}
	if address, is_address := address_parse(name); is_address {
		if address_is_loopback(address) do return {"here", THIS_COMPUTER}
		f.host, f.remote, f.owner = "", address, owner_of(address)
	}
	return site_of(&f)
}

@(private = "file")
find_site :: proc(db: ^Database, name: string) -> (site: Site_Party, refusal: Refusal) {
	wanted := lower(strings.trim_space(name))
	own := site_called(wanted).id
	alike := make([dynamic]Site_Party, context.temp_allocator)
	for s in database_sites(db) {
		if s.id == name || s.id == own || lower(s.name) == wanted do return s, nil
		if wanted != "" && strings.contains(lower(s.name), wanted) do append(&alike, s)
	}
	if len(alike) == 1 do return alike[0], nil
	names := make([]string, len(alike), context.temp_allocator)
	for s, i in alike do names[i] = s.name
	return {}, no_answer("Nothing went to “%s”.%s", words_cut(name, 80), instead(names))
}

// Where it is on disk, "" for those that are known by something else.
@(private = "file")
app_path :: proc(a: App_Party) -> string {
	return strings.has_prefix(a.id, "name:") || a.id == "webkit" || a.id == SYSTEM_ID ? "" : a.id
}

// ── The summary ──

Summary_Line :: struct {
	app:           App_Party,
	site:          Site_Party,
	is_fold:       bool, // all parts of the system
	others:        int, // how many other sites, or parts of the system, it stands for
	host:          string, // the full host when it leads to only one, else the site
	out, inn:      u64,
	connections:   int,
	blocked:       int,
	first, last:   Moment,
	flag:          Maybe(Flag),
	weight:        int,
	flagged:       u64, // the connection to open for it
	is_new:        bool,
	id:            string,
	// Only while it is put together.
	places:        [dynamic]Summary_Place,
	services:      map[string]bool,
}

@(private = "file")
Summary_Place :: struct { site: Site_Party, bytes: u64, host, destination: string, is_mixed: bool }

// What everybody did in some time, folded the way the window folds it.
Summary :: struct {
	lines:       []Summary_Line,
	total:       int, // before they were cut to what was asked for
	out, inn:    u64,
	connections: int,
	apps, sites: int,
	to_look_at:  int, // apps
	new_lines:   int,
	from, to:    Moment,
	knows_new:   bool,
	is_by_hour:  bool, // then it is known in which hour something happened, and not when
	notes:       []string,
	now:         Moment,
}

ask_summary :: proc(r: Record_Reader, q: Inquiry) -> (a: Summary, refusal: Refusal) {
	context.allocator = context.temp_allocator
	check(q, clock_of(r)) or_return
	o := open(r) or_return
	defer database_close(o.db)
	end := q.until != 0 ? min(q.until, o.now) : o.now
	// The connections go back about a day. The hourly totals know the rest, by the hour.
	a.is_by_hour = end - q.since > 86_400 + 60 || database_kept_since(o.db) > q.since
	a.from, a.to, a.now = a.is_by_hour ? f64(hour_of(q.since)) : q.since, end, o.now
	asked := asked_for(&o, q, a.from, end) or_return
	flagged := flagged_flows(&o, a.from, end)
	known: map[string]bool
	known, a.knows_new = database_known_before(o.db, q.since)

	f := Folding{asked = asked, words = strings.fields(lower(q.search)), folds_system = q.show == .All || q.show == .Blocked, known = known, knows_new = a.knows_new}
	totals := a.is_by_hour ? database_totals(o.db, a.from, end) : database_totals_of(o.db, {from = a.from, to = end, apps = asked.apps, sites = asked.sites})
	// A search finds the connection. Its lookup is a stop on it, so it only answers when nothing followed.
	if len(f.words) > 0 {
		for x in flagged do if !flow_is_lookup(x) do f.reached[flow_place(x)] = true
		for t in totals do if t.site.id != LOOKUPS_SITE.id do f.reached[t.destination] = true
	}
	// Amounts come from the totals, so the connections are only there for what there is to look at.
	fold_flagged(&f, flagged)
	for t in totals do fold_total(&f, t)
	refusal = trouble(&o)
	if refusal != nil do return

	a.apps, a.sites, a.to_look_at = len(f.apps), len(f.sites), len(f.to_look_at)
	lines := make([dynamic]Summary_Line, 0, len(f.lines))
	for line in f.lines {
		finish_line(line)
		a.out += line.out
		a.inn += line.inn
		a.connections += line.connections
		if line.is_new do a.new_lines += 1
		switch q.show {
		case .All:
		case .To_Look_At: if line.flag == nil do continue
		case .New: if !line.is_new do continue
		case .Blocked: if line.blocked == 0 do continue
		}
		append(&lines, line^)
	}
	slice.sort_by(lines[:], proc(x, y: Summary_Line) -> bool {
		if x.is_fold != y.is_fold do return y.is_fold
		if x.out + x.inn != y.out + y.inn do return x.out + x.inn > y.out + y.inn
		return x.id < y.id
	})
	if q.show == .To_Look_At do slice.stable_sort_by(lines[:], proc(x, y: Summary_Line) -> bool { return x.weight > y.weight })
	#partial switch q.order {
	case .Sent: slice.stable_sort_by(lines[:], proc(x, y: Summary_Line) -> bool { return x.out > y.out })
	case .Received: slice.stable_sort_by(lines[:], proc(x, y: Summary_Line) -> bool { return x.inn > y.inn })
	}
	a.total = len(lines)
	a.lines = lines[:min(q.limit, len(lines))]

	notes := notes_for(&o, end)
	if a.is_by_hour && a.from < q.since do append(&notes, "Amounts are kept by the hour here, so the first hour counts as a whole.")
	if q.show == .New && !a.knows_new do append(&notes, "Ice has less than a day from before that time, so it can’t say what is new.")
	a.notes = notes[:]
	return
}

@(private = "file")
Folding :: struct {
	asked:        Asked,
	words:        []string,
	folds_system: bool,
	known:        map[string]bool,
	knows_new:    bool,
	reached:      map[string]bool,
	lines:        [dynamic]^Summary_Line,
	by_id:        map[string]^Summary_Line,
	apps, sites, to_look_at: map[string]bool,
}

// The line something belongs to, nil when it isn't what was asked for.
@(private = "file")
fold_line :: proc(f: ^Folding, app: App_Party, site: Site_Party) -> ^Summary_Line {
	asked := f.asked
	if asked.app.id == SYSTEM_ID && !app.is_system || asked.app.id != "" && asked.app.id != SYSTEM_ID && asked.app.id != app.id do return nil
	if asked.site.id != "" && asked.site.id != site.id do return nil
	id := app.id
	is_fold := false
	switch {
	case asked.app.id == SYSTEM_ID:
	// A search answers with pairs, since either end may be what matched.
	case asked.app.id != "" || asked.site.id != "" || len(f.words) > 0: id = strings.concatenate({app.id, "|", site.id})
	case f.folds_system && app.is_system: id, is_fold = SYSTEM_ID, true
	}
	f.apps[app.id] = true
	if site.id != LOOKUPS_SITE.id do f.sites[site.id] = true
	line := f.by_id[id]
	if line == nil {
		line = new_clone(Summary_Line{id = id, app = is_fold ? {SYSTEM_ID, OS_NAME, true, nil} : app, is_fold = is_fold, first = math.INF_F64})
		f.by_id[id] = line
		append(&f.lines, line)
	}
	line.services[app.id] = true
	return line
}

@(private = "file")
fold_place :: proc(line: ^Summary_Line, site: Site_Party, destination: string, bytes: u64) {
	for &p in line.places do if p.site.id == site.id {
		p.bytes += bytes
		p.is_mixed |= p.destination != destination
		return
	}
	append(&line.places, Summary_Place{site, bytes, words_host(destination), destination, false})
}

@(private = "file")
is_first_time :: proc(f: ^Folding, app: App_Party, key: string, site: Site_Party, destination: string) -> bool {
	if !f.knows_new || app.is_system || site.id == LOOKUPS_SITE.id || site.id == "lan" || site.id == "here" do return false
	return !f.known[known_key(key, site.id)] && !f.known[known_key(key, strings.concatenate({"ip:", destination}))]
}

@(private = "file")
fold_flagged :: proc(f: ^Folding, flows: []^Flow) {
	blame := blame_make(flows)
	for x in flows {
		app, site, place := app_of(x.program), flow_site(x), flow_place(x)
		worst: Maybe(Flag)
		weight := -1
		for flag in x.flags do if is_to_blame(blame, flag, x) && finding_weight(x, flag) > weight do worst, weight = flag, finding_weight(x, flag)
		if worst != nil do f.to_look_at[app.id] = true
		if len(f.words) > 0 && (flow_is_lookup(x) && f.reached[place] || !flow_matches(f.words, x, app, site)) do continue
		line := fold_line(f, app, site)
		if line == nil do continue
		fold_place(line, site, place, 0)
		// The newest comes first, so it is the one that is worth opening.
		if weight > (line.flag == nil ? -1 : line.weight) do line.flag, line.weight, line.flagged = worst, weight, x.id
		line.is_new |= is_first_time(f, app, program_app_key(x.program), site, place)
	}
}

@(private = "file")
fold_total :: proc(f: ^Folding, t: Total) {
	if len(f.words) > 0 {
		if t.site.id == LOOKUPS_SITE.id && f.reached[t.destination] do return
		hay := lower(strings.join({t.app.name, t.site.name, t.destination}, " "))
		for word in f.words do if !strings.contains(hay, word) do return
	}
	line := fold_line(f, t.app, t.site)
	if line == nil do return
	fold_place(line, t.site, t.destination, t.out + t.inn)
	line.out += t.out
	line.inn += t.inn
	line.connections += t.connections
	line.blocked += t.blocked
	line.first, line.last = min(line.first, t.first), max(line.last, t.last)
	line.is_new |= is_first_time(f, t.app, t.app_key, t.site, t.destination)
}

@(private = "file")
finish_line :: proc(line: ^Summary_Line) {
	// Lookups never name a line while there is anything else to name it by.
	before :: proc(a, b: Summary_Place) -> bool {
		x, y := a.site.id == LOOKUPS_SITE.id, b.site.id == LOOKUPS_SITE.id
		if x != y do return y
		return a.bytes != b.bytes ? a.bytes > b.bytes : a.site.id < b.site.id
	}
	main := line.places[0]
	real := 0
	for p in line.places {
		if before(p, main) do main = p
		if p.site.id != LOOKUPS_SITE.id do real += 1
	}
	line.site = main.site
	line.host = main.is_mixed ? main.site.name : main.host
	line.others = line.is_fold ? len(line.services) : max(real, 1) - 1
	if line.connections == 0 && line.last == 0 do line.first = 0
}

// Asking for a name isn't going there, and the connection that did may be the next line.
@(private = "file")
line_place :: proc(l: Summary_Line) -> string {
	return l.site.id == LOOKUPS_SITE.id && l.host != l.site.name ? fmt.tprintf("Lookup of %s", l.host) : l.host
}

// ── Single connections ──

Connection_List :: struct {
	flows:    []^Flow,
	blame:    Blame,
	total:    int,
	from, to: Moment,
	notes:    []string,
	now:      Moment,
}

ask_connections :: proc(r: Record_Reader, q: Inquiry) -> (a: Connection_List, refusal: Refusal) {
	context.allocator = context.temp_allocator
	check(q, clock_of(r)) or_return
	o := open(r) or_return
	defer database_close(o.db)
	a.from, a.to, a.now = q.since, q.until != 0 ? min(q.until, o.now) : o.now, o.now
	asked := asked_for(&o, q, a.from, a.to) or_return
	choice := Database_Choice{from = a.from, to = a.to, apps = asked.apps, sites = asked.sites, order = q.order, limit = q.limit}
	choice.is_blocked, choice.is_flagged = q.show == .Blocked, q.show == .To_Look_At
	choice.no_lookups = !q.shows_lookups && !choice.is_flagged && asked.site.id != LOOKUPS_SITE.id
	a.blame = blame_make(flagged_flows(&o, a.from, a.to))

	Wanted :: struct { o: ^Opened, words: []string, blame: Blame, only_flagged: bool }
	wanted := Wanted{&o, strings.fields(lower(q.search)), a.blame, choice.is_flagged}
	flows: [dynamic]^Flow
	if len(wanted.words) == 0 && !choice.is_flagged {
		flows, _ = database_flows(o.db, choice)
		for f in flows do tidy(&o, f)
		a.total = database_count(o.db, choice)
	} else {
		flows, a.total = database_flows(o.db, choice, &wanted, proc(f: ^Flow, data: rawptr) -> bool {
			w := (^Wanted)(data)
			tidy(w.o, f)
			is_flagged := false
			for flag in f.flags do is_flagged |= is_to_blame(w.blame, flag, f)
			return (is_flagged || !w.only_flagged) && (len(w.words) == 0 || flow_matches(w.words, f, app_of(f.program), flow_site(f)))
		})
	}
	a.flows = flows[:]

	notes := notes_for(&o, a.to)
	if kept_since := database_kept_since(o.db); kept_since > q.since {
		append(&notes, fmt.tprintf("Ice keeps the latest 25,000 connections. The list is only complete since %s. The summary knows how much moved before that.", words_moment(kept_since, o.now)))
	}
	if q.show == .New do append(&notes, "Only the summary can tell what is new, so this shows everything.")
	a.notes = notes[:]
	return a, trouble(&o)
}

// What Ice shows a warning for, or what it only noted, each reason once.
@(private = "file")
reasons :: proc(blame: Blame, f: ^Flow, to_look_at: bool) -> []string {
	list := make([dynamic]string, context.temp_allocator)
	for flag in f.flags do if is_to_blame(blame, flag, f) == to_look_at do append(&list, words_reason(flag))
	return list[:]
}

flow_state_word :: proc(f: ^Flow) -> string {
	switch f.state {
	case .Active: return "open"
	case .Closed: return "closed"
	case .Blocked: return f.is_switched ? "switched" : "blocked" // from HTTP/3 to HTTP/2
	}
	return ""
}

flow_protocol :: proc(f: ^Flow) -> string {
	switch {
	case len(f.exchanges) > 0: return f.is_read ? "HTTPS" : "HTTP"
	case f.question != nil, f.remote_port == 53: return "DNS"
	case f.greeting, f.remote_port == 443: return f.transport == .UDP ? "QUIC" : "TLS"
	case f.remote_port == 80: return "HTTP"
	case f.remote_port == 22: return "SSH"
	}
	return f.transport == .UDP ? "UDP" : "TCP"
}

// ── One connection from start to finish ──

SAID_REQUESTS_MAX :: 50
SAID_TEXT_MAX :: 12_000 // of one body, or of one side of a conversation

Opened_Connection :: struct {
	flow:      ^Flow,
	story:     Story,
	kept:      int, // pieces of what was said that whoever started this didn't ask for
	exchanges: []Exchange, // what was said, when it may be told
	sent, got: []u8, // the same, when nobody could take it apart
	request:   int, // which of the exchanges was asked for, from 1. 0: all of them, in short
	notes:     []string,
}

// `request` opens one of the requests on it, counted from 1. 0: none.
ask_connection :: proc(r: Record_Reader, id: string, request := 0) -> (a: Opened_Connection, refusal: Refusal) {
	context.allocator = context.temp_allocator
	id := strings.to_upper(strings.trim_space(id))
	is_id := len(id) >= 8 && len(id) <= 13
	for c in transmute([]u8)id do if hex_digit(c) < 0 do is_id = false
	if !is_id do return a, unclear("“%s” isn’t the ID of a connection. It looks like 662F3A1C09B7E.", words_cut(id, 40))
	o := open(r) or_return
	defer database_close(o.db)
	found := database_flows_from_text(o.db, id)
	if len(found) > 1 do return a, no_answer("More than one connection has an ID that begins with %s. Use all of it, as it is in the list.", id)
	trouble(&o) or_return
	if len(found) == 0 do return a, no_answer("There is no connection %s in the record. Ice keeps the latest 25,000, and those worth a look for a week.", id)
	f := found[0]
	tidy(&o, f)
	if f.lookup.asked_at == 0 do if before := database_lookup(o.db, f); before != nil {
		f.lookup = {asked_at = before.started, answered_at = before.last_moved, server = before.remote}
		if before.question != nil do for answer in before.question.answers do if answer.kind == "A" || answer.kind == "AAAA" do f.lookup.addresses += 1
	}
	if r.shows_contents {
		exchanges, chunks := database_contents(o.db, f.id)
		if request != 0 && (request < 1 || request > len(exchanges)) {
			if len(exchanges) == 0 do return a, No_Answer("Ice didn’t read any request on this connection.")
			return a, no_answer("There is no request %d. This connection has %d.", request, len(exchanges))
		}
		a.exchanges, a.request = exchanges[:], request
		if len(exchanges) == 0 {
			sent, got: [dynamic]u8
			for c in chunks do append(c.is_outbound ? &sent : &got, ..c.bytes)
			a.sent, a.got = sent[:], got[:]
		}
	} else {
		a.kept = database_count_contents(o.db, f.id)
	}
	// Passwords get handed over this way, and that has nothing to do with what was said on the connection.
	f.program.command = strings.join(secrets_hide_arguments(strings.fields(f.program.command)), " ")
	a.flow, a.story = f, story_make(o.store, f, o.now)
	notes := make([dynamic]string)
	if f.state != .Active && o.recorder.is == .Stopped do recorder_notes(o.recorder, 0, false, o.now, &notes)
	a.notes = notes[:]
	return a, trouble(&o)
}

// ── How Ice is doing ──

App_Reasons :: struct { id, app: string, why: []string }

Record_Status :: struct {
	recorder:       Recorder,
	extent:         Database_Extent,
	since:          Moment, // the connections are complete from here on, 0 when there are none
	mode:           Firewall_Mode,
	rules:          int, // that are on
	reads_along:    bool,
	to_look_at:     []App_Reasons, // in the last day
	shows_contents: bool,
	notes:          []string,
	now:            Moment,
}

ask_status :: proc(r: Record_Reader) -> (a: Record_Status, refusal: Refusal) {
	context.allocator = context.temp_allocator
	o := open(r) or_return
	defer database_close(o.db)
	flagged := flagged_flows(&o, o.now - 86_400, o.now)
	blame := blame_make(flagged)
	apps: [dynamic]App_Reasons
	for f in flagged {
		why := reasons(blame, f, true)
		if len(why) == 0 do continue
		app := app_of(f.program)
		at := -1
		for x, i in apps do if x.id == app.id do at = i
		if at < 0 { at = len(apps); append(&apps, App_Reasons{app.id, app.name, nil}) }
		all := slice.to_dynamic(apps[at].why)
		for one in why do if !slice.contains(all[:], one) do append(&all, one)
		apps[at].why = all[:]
	}
	p, has_preferences := preferences_read(o.folder)
	if !has_preferences do p.firewall, p.reading = FIREWALL_DEFAULT, reading_default()
	is_reading_stopped, _ := database_take(bool, o.db, READING_STOPPED)
	a = {recorder = o.recorder, extent = database_extent(o.db), mode = p.firewall.mode, to_look_at = apps[:], shows_contents = r.shows_contents, now = o.now}
	a.since = database_kept_since(o.db)
	if a.since == 0 do a.since = a.extent.first
	a.reads_along = reading_has_targets(p.reading) && !is_reading_stopped
	for rule in p.firewall.rules do if rule.is_on do a.rules += 1
	notes: [dynamic]string
	recorder_notes(o.recorder, a.extent.last, o.is_missing, o.now, &notes)
	a.notes = notes[:]
	return a, trouble(&o)
}

// ── Who runs an address ──

Address_Owner :: struct { address: string, network: string, owner: Owner, kind: string }

// Nobody is asked: the list came with Ice.
ask_address :: proc(text: string) -> (a: Address_Owner, refusal: Refusal) {
	text := strings.trim_space(text)
	address, ok := address_parse(text)
	if !ok do return a, unclear("“%s” isn’t an IP address. Names aren’t looked up, because nothing here goes online.", words_cut(text, 80))
	a.address = text
	if address_is_loopback(address) || address_is_nearby(address) || address_is_shared(address) {
		a.network = words_capital(site_called(text).name)
		return
	}
	a.owner, a.kind = owner_of(address), network_kind(address)
	a.network = a.owner.organization != "" ? a.owner.organization : "Unknown"
	return
}

// ── In words, and as data ──

Reply_To_Inquiry :: union { Summary, Connection_List, Opened_Connection, Record_Status, Address_Owner }

inquiry_text :: proc(a: Reply_To_Inquiry) -> string {
	a := a
	switch &v in a {
	case Summary: return summary_text(&v)
	case Connection_List: return list_text(&v)
	case Opened_Connection: return connection_text(&v)
	case Record_Status: return status_text(&v)
	case Address_Owner: return address_text_of(&v)
	}
	return ""
}

inquiry_json :: proc(a: Reply_To_Inquiry) -> Json {
	a := a
	switch &v in a {
	case Summary: return summary_json(&v)
	case Connection_List: return list_json(&v)
	case Opened_Connection: return connection_json(&v)
	case Record_Status: return status_json(&v)
	case Address_Owner: return address_json(&v)
	}
	return nil
}

@(private = "file")
if_text :: proc(s: string) -> Json { return s == "" ? nil : Json(s) }
@(private = "file")
if_true :: proc(b: bool) -> Json { return b ? Json(true) : nil }
@(private = "file")
if_some :: proc(n: int) -> Json { return n == 0 ? nil : Json(i64(n)) }
@(private = "file")
moment_json :: proc(m: Moment) -> Json { return m == 0 ? nil : Json(words_iso(m)) }

// Columns no wider than what is in them, and what is longer than its column is cut.
@(private = "file")
table :: proc(b: ^strings.Builder, head: [7]string, rows: [][7]string, widest: [7]int) {
	cells := make([][7]string, len(rows) + 1, context.temp_allocator)
	cells[0] = head
	copy(cells[1:], rows)
	widths: [7]int
	for &row in cells do for &cell, i in row {
		clean, _ := strings.replace_all(visible(cell, max(int), keeps_lines = true), "\n", " ", context.temp_allocator)
		cell = words_cut(clean, widest[i])
		widths[i] = max(widths[i], strings.rune_count(cell))
	}
	for &row in cells {
		last := len(row) - 1
		for last > 0 && row[last] == "" do last -= 1
		for cell, i in row[:last + 1] {
			strings.write_string(b, cell)
			if i < last do for _ in strings.rune_count(cell) ..< widths[i] + 2 do strings.write_byte(b, ' ')
		}
		strings.write_byte(b, '\n')
	}
}

@(private = "file")
write_notes :: proc(b: ^strings.Builder, notes: []string) { for note in notes do fmt.sbprintln(b, note) }

@(private = "file")
summary_text :: proc(a: ^Summary) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintfln(&b, "%s to %s: %s, %s sent, %s received", words_moment(a.from, a.now), words_moment(a.to, a.now), words_count(a.connections, "connection"), words_bytes(a.out), words_bytes(a.inn))
	write_notes(&b, a.notes)
	if len(a.lines) == 0 {
		strings.write_string(&b, "\nNothing.\n")
		return strings.to_string(b)
	}
	strings.write_byte(&b, '\n')
	rows := make([][7]string, len(a.lines), context.temp_allocator)
	for l, i in a.lines {
		marks := make([dynamic]string, context.temp_allocator)
		if l.is_new do append(&marks, "New")
		if l.blocked > 0 do append(&marks, fmt.tprintf("%d blocked", l.blocked))
		if flag, has := l.flag.?; has do append(&marks, words_reason(flag))
		place := line_place(l)
		rows[i] = {
			l.app.name, l.others > 0 ? fmt.tprintf("%s and %d more", place, l.others) : place, words_bytes(l.out), words_bytes(l.inn), fmt.tprint(l.connections),
			words_moment(l.last, a.now), strings.join(marks[:], ", ", context.temp_allocator),
		}
	}
	table(&b, {"APP", "SITE", "SENT", "RECEIVED", "CONNECTIONS", a.is_by_hour ? "LAST HOUR" : "LAST", ""}, rows, {28, 38, 12, 12, 11, 20, 60})
	if a.total > len(a.lines) do fmt.sbprintfln(&b, "\n%d more. Use --limit to see them.", a.total - len(a.lines))
	return strings.to_string(b)
}

@(private = "file")
summary_json :: proc(a: ^Summary) -> Json {
	lines := make([]Json, len(a.lines), context.temp_allocator)
	for l, i in a.lines {
		// Two programs of the same name aren't the same program.
		has_twin := false
		for other in a.lines do has_twin |= other.app.name == l.app.name && other.app.id != l.app.id
		o := json_object()
		json_put(&o, "app", l.app.name)
		if has_twin do json_put(&o, "path", if_text(app_path(l.app)))
		if l.is_fold do json_put(&o, "services", i64(l.others))
		json_put(&o, "site", l.site.name)
		if !l.is_fold && l.host != l.site.name do json_put(&o, "host", l.host)
		if !l.is_fold do json_put(&o, "otherSites", if_some(l.others))
		json_put(&o, "sent", json_amount(l.out))
		json_put(&o, "received", json_amount(l.inn))
		json_put(&o, "connections", i64(l.connections))
		json_put(&o, "blocked", if_some(l.blocked))
		json_put(&o, a.is_by_hour ? "firstHour" : "first", moment_json(l.first))
		json_put(&o, a.is_by_hour ? "lastHour" : "last", moment_json(l.last))
		json_put(&o, "isNew", if_true(l.is_new))
		if flag, has := l.flag.?; has {
			json_put(&o, "toLookAt", words_reason(flag))
			json_put(&o, "connection", flow_id_text(l.flagged))
		}
		lines[i] = o[:]
	}
	return json_of(
		{"from", moment_json(a.from)}, {"to", moment_json(a.to)}, {"notes", json_texts(a.notes)},
		{"sent", json_amount(a.out)}, {"received", json_amount(a.inn)}, {"connections", i64(a.connections)},
		{"apps", i64(a.apps)}, {"sites", i64(a.sites)}, {"appsToLookAt", i64(a.to_look_at)}, {"linesWithSomethingNew", a.knows_new ? Json(i64(a.new_lines)) : nil},
		{"linesInAll", i64(a.total)}, {"lines", lines},
	)
}

// Nothing is only said when the system counted.
@(private = "file")
amount_words :: proc(f: ^Flow, bytes: u64) -> string {
	if !f.is_uncounted do return words_bytes(bytes)
	return bytes == 0 ? "not counted" : fmt.tprintf("at least %s", words_bytes(bytes))
}

@(private = "file")
list_text :: proc(a: ^Connection_List) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintfln(&b, "%s to %s: %s", words_moment(a.from, a.now), words_moment(a.to, a.now), words_count(a.total, "connection"))
	write_notes(&b, a.notes)
	if len(a.flows) == 0 do return strings.to_string(b)
	strings.write_byte(&b, '\n')
	rows := make([][7]string, len(a.flows), context.temp_allocator)
	for f, i in a.flows do rows[i] = {
		flow_id_text(f.id), fmt.tprintf("%s %s %s:%d", app_of(f.program).name, f.is_inbound ? "from" : "to", words_host(flow_place(f)), f.remote_port),
		amount_words(f, f.out), amount_words(f, f.inn), flow_state_word(f), words_moment(f.started, a.now), strings.join(reasons(a.blame, f, true), ", ", context.temp_allocator),
	}
	table(&b, {"ID", "APP TO HOST", "SENT", "RECEIVED", "STATE", "BEGAN", ""}, rows, {36, 44, 18, 18, 11, 20, 60})
	if a.total > len(a.flows) do fmt.sbprintfln(&b, "\n%d more. Use --limit or --until to see them.", a.total - len(a.flows))
	return strings.to_string(b)
}

@(private = "file")
list_json :: proc(a: ^Connection_List) -> Json {
	list := make([]Json, len(a.flows), context.temp_allocator)
	for f, i in a.flows {
		site, host, address := flow_site(f), words_host(flow_place(f)), address_text(f.remote)
		list[i] = json_of(
			{"id", flow_id_text(f.id)}, {"began", moment_json(f.started)}, {"seconds", math.round(max(0, flow_end(f) - f.started) * 10) / 10},
			{"app", app_of(f.program).name}, {"site", site.name == host ? nil : Json(site.name)}, {"host", host},
			{"address", host == address ? nil : Json(address)}, {"port", i64(f.remote_port)}, {"protocol", flow_protocol(f)},
			{"network", if_text(f.owner.organization)}, {"country", if_text(f.owner.country)},
			{"isIncoming", if_true(f.is_inbound)}, {"state", flow_state_word(f)},
			{"sent", json_amount(f.out)}, {"received", json_amount(f.inn)}, {"isAtLeast", if_true(f.is_uncounted)},
			{"toLookAt", json_texts(reasons(a.blame, f, true))}, {"alsoNoted", json_texts(reasons(a.blame, f, false))},
		)
	}
	return json_of({"from", moment_json(a.from)}, {"to", moment_json(a.to)}, {"notes", json_texts(a.notes)}, {"connectionsInAll", i64(a.total)}, {"connections", list})
}

// Where a secret was found names the request it was in, which is something that was said.
@(private = "file")
seen_text :: proc(a: ^Opened_Connection, flag: Flag) -> string {
	for x in a.flow.findings do if x.flag == flag {
		if len(a.exchanges) > 0 || len(a.sent) + len(a.got) > 0 do return secrets_hide(x.detail)
		return flag == .Secret_Sent ? x.title : x.detail
	}
	return ""
}

// What a warning is about stands with the warning.
@(private = "file")
SAW :: "What Ice saw"

@(private = "file")
stop_facts :: proc(s: Stop) -> []string {
	list := make([dynamic]string, context.temp_allocator)
	for facts in ([2][]Fact{s.facts, s.details}) do for f in facts do if f.label != SAW do append(&list, fmt.tprintf("%s: %s", f.label, f.value))
	return list[:]
}

@(private = "file")
connection_json :: proc(a: ^Opened_Connection) -> Json {
	warnings :: proc(a: ^Opened_Connection, is_worth_it: bool) -> Json {
		list := make([dynamic]Json, context.temp_allocator)
		for stop in a.story.stops do for flag in stop.flags do if is_worth_a_look(flag, a.flow) == is_worth_it do append(&list, json_of(
			{"what", words_reason(flag)}, {"means", words_explanation(flag, a.story.app.name)}, {"isSerious", if_true(finding_severity(a.flow, flag) == .Serious)}, {"saw", if_text(seen_text(a, flag))},
		))
		return len(list) == 0 ? nil : Json(list[:])
	}
	f := a.flow
	steps := make([]Json, len(a.story.stops), context.temp_allocator)
	for s, i in a.story.stops do steps[i] = json_of({"step", s.label}, {"time", if_text(s.time)}, {"what", s.headline}, {"facts", json_texts(stop_facts(s))})
	return json_of(
		{"id", flow_id_text(f.id)}, {"story", sentence_text(a.story.sentence)}, {"notes", json_texts(a.notes)}, {"began", moment_json(f.started)}, {"state", flow_state_word(f)},
		{"sent", json_amount(f.out)}, {"received", json_amount(f.inn)}, {"isAtLeast", if_true(f.is_uncounted)},
		{"toLookAt", warnings(a, true)}, {"alsoNoted", warnings(a, false)}, {"steps", steps}, {"said", said_json(a)},
	)
}

@(private = "file")
said_json :: proc(a: ^Opened_Connection) -> Json {
	asked :: proc(x: ^Exchange) -> Json { return words_cut(secrets_hide(strings.concatenate({x.method, " ", exchange_address(x)}, context.temp_allocator)), 500) }
	switch {
	case a.kept > 0: return fmt.tprintf("Ice read along and kept %s of it. This program was started without --contents, so it doesn’t show them. Only the person at %s can change that.", words_count(a.kept, "piece"), THIS_COMPUTER)
	case a.request > 0:
		x := &a.exchanges[a.request - 1]
		return json_of(
			{"request", i64(a.request)}, {"at", moment_json(x.at)}, {"asked", asked(x)}, {"status", if_some(x.status)},
			{"sentHeaders", headers_json(x.request_headers)}, {"sentBody", body_json(x.request_body, x.request_headers)},
			{"receivedHeaders", headers_json(x.answer_headers)}, {"receivedBody", body_json(x.answer_body, x.answer_headers)},
		)
	case len(a.exchanges) > 0:
		list := make([]Json, min(SAID_REQUESTS_MAX, len(a.exchanges)), context.temp_allocator)
		for &one, i in list {
			x := &a.exchanges[i]
			one = json_of(
				{"request", i64(i + 1)}, {"at", moment_json(x.at)}, {"asked", asked(x)}, {"status", if_some(x.status)},
				{"sent", i64(x.request_size)}, {"received", i64(x.answer_size)}, {"type", if_text(header_value(x.answer_headers, "content-type"))},
			)
		}
		return json_of({"requestsInAll", i64(len(a.exchanges))}, {"requests", list})
	case len(a.sent) + len(a.got) > 0:
		return json_of(
			{"sent", readable_json(readable_conversation(a.sent, context.temp_allocator), 0)},
			{"received", readable_json(readable_conversation(a.got, context.temp_allocator), 0)},
		)
	}
	return nil
}

@(private = "file")
header_value :: proc(headers: []Header, name: string) -> string {
	for h in headers do if strings.equal_fold(h.name, name) do return h.value
	return ""
}

@(private = "file")
headers_json :: proc(headers: []Header) -> Json {
	list := make([]string, min(60, len(headers)), context.temp_allocator)
	for &text, i in list do text = fmt.tprintf("%s: %s", headers[i].name, words_cut(secrets_hide_header(headers[i]), 500))
	return json_texts(list)
}

@(private = "file")
body_json :: proc(body: []u8, headers: []Header) -> Json {
	return readable_json(readable_make(body, header_value(headers, "content-type"), header_value(headers, "content-encoding"), context.temp_allocator), len(body))
}

// Secrets go before it is cut, or half of one could stay without looking like one.
@(private = "file")
readable_json :: proc(r: Readable, length: int) -> Json {
	if r.kind == .Bytes do return length > 0 ? Json(fmt.tprintf("%s, %s", r.title, words_bytes(u64(length)))) : Json(r.title)
	return if_text(words_cut(secrets_hide(words_cut(r.text, SAID_TEXT_MAX * 2)), SAID_TEXT_MAX))
}

@(private = "file")
connection_text :: proc(a: ^Opened_Connection) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintln(&b, sentence_text(a.story.sentence))
	write_notes(&b, a.notes)
	for stop in a.story.stops do for flag in stop.flags {
		fmt.sbprintfln(&b, "\n%s: %s. %s", is_worth_a_look(flag, a.flow) ? "To look at" : "Noted", words_reason(flag), words_explanation(flag, a.story.app.name))
		if saw := seen_text(a, flag); saw != "" do fmt.sbprintfln(&b, "  %s", saw)
	}
	for s in a.story.stops {
		fmt.sbprintfln(&b, s.time == "" ? "\n%s%s\n  %s" : "\n%s (%s)\n  %s", s.label, s.time, s.headline)
		for fact in stop_facts(s) do fmt.sbprintfln(&b, "  %s", fact)
	}
	if said := said_json(a); said != nil {
		text, is_text := said.(string)
		fmt.sbprintfln(&b, "\nSaid\n%s%s", is_text ? "  " : "", is_text ? text : json_page(said))
	}
	return visible(strings.to_string(b), max(int), keeps_lines = true)
}

@(private = "file")
status_text :: proc(a: ^Record_Status) -> string {
	b := strings.builder_make(context.temp_allocator)
	now := a.now
	fmt.sbprintf(&b, "Ice %s is ", VERSION)
	switch a.recorder.is {
	case .Running: if a.recorder.since > 0 do fmt.sbprintfln(&b, "running since %s.", words_moment(a.recorder.since, now)); else do fmt.sbprintln(&b, "running.")
	case .Stopped: fmt.sbprintln(&b, "not running.")
	case .Unknown: fmt.sbprintln(&b, "there, and " + OS_NAME + " doesn’t say whether it is running.")
	}
	if a.recorder.is != .Stopped do write_notes(&b, a.notes)
	if a.extent.last > 0 do fmt.sbprintfln(&b, "Last seen: %s", words_moment(a.extent.last, now))
	fmt.sbprintf(&b, "Record: %s", words_count(a.extent.connections, "connection"))
	if a.since > 0 do fmt.sbprintf(&b, " since %s", words_moment(a.since, now))
	if a.extent.totals_since > 0 do fmt.sbprintf(&b, ", totals since %s", words_moment(a.extent.totals_since, now))
	fmt.sbprintfln(&b, "\nMode: %s. %s", MODE_WORDS[a.mode], MODE_MEANING[a.mode])
	fmt.sbprintfln(&b, "Reading along: %s", a.reads_along ? "On" : "Off")
	fmt.sbprintfln(&b, "To look at in the last day:%s", len(a.to_look_at) == 0 ? " Nothing" : "")
	for x in a.to_look_at do fmt.sbprintfln(&b, "  %s: %s", x.app, strings.join(x.why, ", ", context.temp_allocator))
	return visible(strings.to_string(b), max(int), keeps_lines = true)
}

@(private = "file")
status_json :: proc(a: ^Record_Status) -> Json {
	list := make([]Json, len(a.to_look_at), context.temp_allocator)
	for x, i in a.to_look_at do list[i] = json_of({"app", x.app}, {"why", json_texts(x.why)})
	is_recording: Json
	if a.recorder.is != .Unknown do is_recording = a.recorder.is == .Running
	return json_of(
		{"version", VERSION}, {"isRecording", is_recording}, {"notes", json_texts(a.notes)}, {"lastSeen", moment_json(a.extent.last)},
		{"connections", i64(a.extent.connections)}, {"connectionsSince", moment_json(a.since)}, {"totalsSince", moment_json(a.extent.totals_since)},
		{"mode", MODE_WORDS[a.mode]}, {"modeMeans", MODE_MEANING[a.mode]}, {"rules", i64(a.rules)},
		{"readsContents", a.reads_along}, {"showsContentsHere", a.shows_contents}, {"toLookAtInLastDay", list},
	)
}

@(private = "file")
address_text_of :: proc(a: ^Address_Owner) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, "%s: %s", a.address, a.network)
	if a.owner.asn != 0 do fmt.sbprintf(&b, ", %s", asn_text(a.owner))
	if country := country_name(a.owner.country); country != "" do fmt.sbprintf(&b, ", registered in %s", country)
	strings.write_byte(&b, '\n')
	return visible(strings.to_string(b), max(int), keeps_lines = true)
}

@(private = "file")
address_json :: proc(a: ^Address_Owner) -> Json {
	return json_of({"address", a.address}, {"network", a.network}, {"number", if_text(asn_text(a.owner))}, {"country", if_text(a.owner.country)}, {"kind", if_text(a.kind)})
}
