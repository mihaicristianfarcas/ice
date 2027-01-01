package ice

import "core:math"
import "core:mem/virtual"
import "core:slice"
import "core:strings"

// The handful of lines on screen, folded from thousands of connections, like IceKit's LineBoard. Helpers belong to their
// app, parts of the system to one row, hosts to their site. Every connection stays reachable through its line.

BAR_COUNT :: 90

// Heights run 0 to 1 on a fixed scale, so two lines can be compared by eye.
Bar :: struct { out, inn: f32 }

Axis :: struct { start, width: f64 }

// Where bars like these stood on an earlier axis: `place * scale + offset`, in bars from the left.
Axis_Move :: struct { scale, offset: f64 }

axis_before :: proc(m: Axis_Move, place: f64) -> f64 { return place * m.scale + m.offset }

// None when the bars stand for something else now, or for a time so much later that nothing leads from one to the other.
axis_move :: proc(now, earlier: Axis) -> (m: Axis_Move, ok: bool) {
	if earlier.width <= 0 do return
	m = {now.width / earlier.width, (now.start - earlier.start) / earlier.width}
	return m, m.scale >= 0.9 && m.scale <= 4 && m.offset >= -0.5 && m.offset <= 8
}

// 100 bytes is barely there, 10 MB fills the height.
bar_height :: proc(bytes: u64) -> f32 {
	if bytes == 0 do return 0
	return f32(clamp((math.log10(f64(bytes)) - 1.4) / 5.6, 0.08, 1))
}

Scope_Kind :: enum u8 { All, System, App, Site, Pair } // Pair: "app|site", when only their totals are left
Scope :: struct { kind: Scope_Kind, id: string }
Filter :: enum u8 { All, To_Look_At, New }

Span :: enum u8 { Now, Hour, Day, Week }
SPAN_LENGTH := [Span]f64{.Now = 300, .Hour = 3_600, .Day = 86_400, .Week = 7 * 86_400}
SPAN_LABEL := [Span]string{.Now = "Last 5 minutes", .Hour = "Last hour", .Day = "Last day", .Week = "Last week"}

Opens :: union { Scope, u64 } // another page of lines, or one connection

Line :: struct {
	id:           string,
	app:          App_Party,
	site:         Site_Party,
	others:       int, // how many other sites, or services of the system, it stands for
	host:         string, // the full host when it leads to only one
	bars:         [BAR_COUNT]Bar,
	bytes, sent:  u64,
	connections:  int,
	blocked:      int,
	flag:         Maybe(Flag),
	flagged_flow: u64,
	is_new:       bool,
	first, last:  Moment, // when something began, or an hour in which something moved
	opens:        Opens,
}

Board :: struct {
	arena:       virtual.Arena,
	lines:       []Line,
	bars:        [BAR_COUNT]Bar, // everything on the page as one line
	bytes:       u64,
	apps, sites: int,
	connections: int,
	total:       int, // apps, without the system
	flagged:     int,
	new:         int,
	axis:        Axis,
	start, end:  Moment,
	is_short:    bool, // the record begins later than the span that was asked for
}

Question :: struct {
	scope:  Scope,
	filter: Filter,
	search: string,
	span:   Span,
	now:    Moment,
	mark:   ^Snapshot, // instead of a length of time
	older:  ^Older, // nil when the connections are all there is
}

board_free :: proc(b: ^Board) {
	if b == nil do return
	virtual.arena_destroy(&b.arena)
	free(b)
}

// Steps, not a slide: bars keep their place until the next one begins. A record that doesn't reach back as far as was asked
// covers what there is, instead of crowding it into the last few bars.
board_span :: proc(span: Span, now, oldest: Moment) -> (start, end: Moment, is_short: bool) {
	length := SPAN_LENGTH[span]
	asked := now - length
	if span == .Now {
		step := length / BAR_COUNT
		end = math.ceil(now / step) * step
		return end - length, end, false
	}
	first := max(asked, min(oldest, now - SPAN_LENGTH[.Now]))
	step := max(1, math.ceil((now - first) / BAR_COUNT))
	end = math.ceil(now / step) * step
	if first > asked do return first, end, first - asked > (now - asked) / 20
	return end - step * BAR_COUNT, end, false
}

// From a marked moment on. No further back than Ice remembers.
board_since :: proc(at, now: Moment) -> (start, end: Moment) {
	first := clamp(at, now - SPAN_LENGTH[.Week], now - 60)
	step := max(1, math.ceil((now - first) / BAR_COUNT))
	return first, first + step * BAR_COUNT
}

// A mark knows programs by what they are on disk. A span knows them as the lines do.
@(private = "file")
is_known :: proc(q: Question, known: map[string]bool, f: ^Flow, pair, site: string) -> bool {
	if q.mark == nil && q.older != nil && q.older.knows do return older_knows(q.older, program_app_key(f.program), site, address_text(f.remote))
	return q.mark == nil ? known[pair] : known[known_key(program_app_key(f.program), site)] || known[known_key(program_app_key(f.program), strings.concatenate({"ip:", address_text(f.remote)}, context.temp_allocator))]
}

@(private = "file")
Place :: struct {
	site:     Site_Party,
	bytes:    u64,
	host:     string,
	is_mixed: bool, // more than one host
}

@(private = "file")
Group :: struct {
	app:              App_Party,
	out, inn:         [BAR_COUNT]u64,
	places:           [dynamic]Place,
	services:         map[string]bool,
	bytes, sent:      u64,
	connections:      int,
	blocked:          int,
	flag:             Maybe(Flag),
	flag_weight:      int,
	flagged_flow:     u64,
	flagged_at:       Moment,
	is_new:           bool,
	newest, telling:  u64, // the newest connection, and the newest that carried something
	newest_at:        Moment,
	telling_at:       Moment,
	first, last:      Moment,
}

// Everything worked out on the way is gone at the end of the frame. What the board keeps is in its own arena, so it can
// outlive the connections it was made from. `behind`: also every connection behind the lines, in the order they came.
board_make :: proc(s: ^Store, q: Question, behind: ^[dynamic]^Flow = nil) -> ^Board {
	context.allocator = context.temp_allocator
	b := new(Board, s.allocator)
	_ = virtual.arena_init_growing(&b.arena, 64 * 1024)
	kept := virtual.arena_allocator(&b.arena)

	oldest := q.now
	for f in s.flows do oldest = min(oldest, f.started)
	until := q.older != nil ? q.older.until : 0
	if until > 0 do for p in q.older.pairs do if len(p.hours) > 0 do oldest = min(oldest, p.hours[0].at)
	if q.mark == nil do b.start, b.end, b.is_short = board_span(q.span, q.now, oldest)
	else do b.start, b.end = board_since(q.mark.at, q.now)
	width := (b.end - b.start) / BAR_COUNT
	b.axis = {b.start, width}

	words := strings.fields(strings.to_lower(q.search))
	// On the first day everything would be new, which says nothing.
	knows_before := q.span != .Week && len(s.flows) > 0 && b.start - oldest >= 86_400
	if q.older != nil && q.older.knows do knows_before = true
	known: map[string]bool
	if q.mark != nil do knows_before, known = true, mark_known(q.mark)
	else if knows_before && (q.older == nil || !q.older.knows) do for f in s.flows do if f.started < b.start do known[strings.concatenate({app_of(f.program).id, "|", site_of(f).id})] = true

	groups: map[string]^Group
	order: [dynamic]string
	apps, sites, to_look_at: map[string]bool
	all_out, all_in: [BAR_COUNT]u64

	behind_groups: [dynamic]^Group
	blame := blame_make(s.flows[:])
	for f in s.flows {
		if f.last_moved < b.start && f.started < b.start || f.started > b.end do continue
		app, site := app_of(f.program), site_of(f)
		pair := strings.concatenate({app.id, "|", site.id})
		key := line_key(q, len(words) > 0, app, site, pair)
		if key == "" || len(words) > 0 && !flow_matches(words, f, app, site) do continue

		g := group_of(&groups, &order, key, app)
		// What happened on it before that, the totals know.
		is_counted := f.started >= until
		apps[app.id] = true
		sites[site.id] = true
		g.services[app.id] = true
		if is_counted { g.connections += 1; b.connections += 1 }
		g.first, g.last = g.first == 0 ? f.started : min(g.first, f.started), max(g.last, flow_end(f))
		if behind != nil { append(behind, f); append(&behind_groups, g) }
		if f.state == .Blocked && is_counted do g.blocked += 1
		if f.started >= g.newest_at do g.newest, g.newest_at = f.id, f.started
		if flow_bytes(f) > 0 && f.started >= g.telling_at do g.telling, g.telling_at = f.id, f.started
		if knows_before && !app.is_system && site.id != "lan" && f.started >= b.start && !is_known(q, known, f, pair, site.id) do g.is_new = true

		for flag in f.flags {
			if !is_to_blame(blame, flag, f) || store_is_muted(s, flag, app.id) do continue
			to_look_at[app.id] = true
			weight := finding_weight(f, flag)
			if g.flag == nil || weight > g.flag_weight || weight == g.flag_weight && f.started >= g.flagged_at {
				g.flag, g.flag_weight, g.flagged_flow, g.flagged_at = flag, weight, f.id, f.started
			}
		}

		host := flow_destination(f)
		place: ^Place
		for &p in g.places do if p.site.id == site.id { place = &p; break }
		if place == nil {
			append(&g.places, Place{site = site, host = host})
			place = &g.places[len(g.places) - 1]
		} else if place.host != host {
			place.is_mixed = true
		}

		out, inn: u64
		if len(f.activity.samples) > 0 {
			for sample in f.activity.samples {
				at := (f.started + f64(sample.offset) - b.start) / width
				if !is_counted && f.started + f64(sample.offset) < until do continue
				if at < 0 || at >= BAR_COUNT do continue
				g.out[int(at)] += sample.out
				g.inn[int(at)] += sample.inn
				all_out[int(at)] += sample.out
				all_in[int(at)] += sample.inn
				out += sample.out
				inn += sample.inn
			}
		} else if is_counted {
			out, inn = f.out, f.inn
		}
		// What moved before this span isn't a part of it.
		if f.started >= b.start && is_counted do out, inn = f.out, f.inn
		place.bytes += out + inn
		g.bytes += out + inn
		g.sent += out
		b.bytes += out + inn
	}

	if until > 0 do for &p in q.older.pairs {
		pair := strings.concatenate({p.app.id, "|", p.site.id})
		key := line_key(q, len(words) > 0, p.app, p.site, pair)
		if key == "" do continue
		if len(words) > 0 {
			hay := strings.to_lower(strings.join({p.app.name, p.site.name, p.destination}, " "))
			fits := true
			for w in words do fits &&= strings.contains(hay, w)
			if !fits do continue
		}
		g: ^Group
		place: ^Place
		for h in p.hours {
			if h.at < b.start || h.at >= b.end || h.at >= until do continue
			if g == nil {
				g = group_of(&groups, &order, key, p.app)
				apps[p.app.id], sites[p.site.id], g.services[p.app.id] = true, true, true
				for &other in g.places do if other.site.id == p.site.id { place = &other; break }
				host := words_host(p.destination)
				if place == nil {
					append(&g.places, Place{site = p.site, host = host})
					place = &g.places[len(g.places) - 1]
				} else if place.host != host do place.is_mixed = true
				if knows_before && !p.app.is_system && p.site.id != "lan" && p.site.id != LOOKUPS_SITE.id {
					is_old := q.mark != nil ? known[known_key(p.app_key, p.site.id)] || known[known_key(p.app_key, strings.concatenate({"ip:", p.destination}))] : older_knows(q.older, p.app_key, p.site.id, p.destination)
					if !is_old do g.is_new = true
				}
			}
			at := int((h.at - b.start) / width)
			g.out[at] += h.out; g.inn[at] += h.inn
			all_out[at] += h.out; all_in[at] += h.inn
			place.bytes += h.out + h.inn
			g.bytes += h.out + h.inn
			g.sent += h.out
			g.connections += h.connections
			g.blocked += h.blocked
			g.first, g.last = g.first == 0 ? h.at : min(g.first, h.at), max(g.last, h.at)
			b.bytes += h.out + h.inn
			b.connections += h.connections
		}
	}

	b.apps, b.sites, b.flagged = len(apps), len(sites), len(to_look_at)
	for &bar, i in b.bars do bar = {bar_height(all_out[i]), bar_height(all_in[i])}

	is_shown :: proc(q: Question, g: ^Group) -> bool { return q.filter == .All || q.filter == .To_Look_At && g.flag != nil || q.filter == .New && g.is_new }
	if behind != nil {
		n := 0
		for g, i in behind_groups do if is_shown(q, g) { behind[n] = behind[i]; n += 1 }
		resize(behind, n)
	}

	lines := make([dynamic]Line, 0, len(order), kept)
	for key in order {
		g := groups[key]
		if key != SYSTEM_ID && !g.app.is_system do b.total += 1
		if g.is_new do b.new += 1
		if !is_shown(q, g) do continue
		main := g.places[0]
		for p in g.places[1:] do if p.bytes > main.bytes || p.bytes == main.bytes && p.site.id < main.site.id do main = p
		others := key == SYSTEM_ID ? len(g.services) : len(g.places) - 1
		line := Line {
			id = strings.clone(key, kept),
			app = app_clone(g.app, kept),
			site = {strings.clone(main.site.id, kept), strings.clone(main.site.name, kept)},
			others = others,
			host = strings.clone(main.is_mixed ? main.site.name : main.host, kept),
			bytes = g.bytes, sent = g.sent, connections = g.connections, blocked = g.blocked,
			flag = g.flag, flagged_flow = g.flagged_flow, is_new = g.is_new, first = g.first, last = g.last,
		}
		for &bar, i in line.bars do bar = {bar_height(g.out[i]), bar_height(g.inn[i])}
		switch {
		case key == SYSTEM_ID: line.opens = Scope{.System, ""}
		case q.scope.kind == .Pair:
		case q.filter == .To_Look_At: line.opens = g.flagged_flow
		case g.newest == 0 && (others == 0 || strings.contains_rune(key, '|')): line.opens = Scope{.Pair, strings.concatenate({g.app.id, "|", main.site.id}, kept)}
		case others == 0 || strings.contains_rune(key, '|'): line.opens = g.telling != 0 ? g.telling : g.newest
		case: line.opens = Scope{.App, line.id}
		}
		append(&lines, line)
	}
	slice.sort_by(lines[:], proc(x, y: Line) -> bool {
		if (x.id == SYSTEM_ID) != (y.id == SYSTEM_ID) do return y.id == SYSTEM_ID
		return x.bytes != y.bytes ? x.bytes > y.bytes : x.id < y.id
	})
	b.lines = lines[:]
	return b
}

// The line that something belongs to, "" when it isn't on this page.
@(private = "file")
line_key :: proc(q: Question, is_search: bool, app: App_Party, site: Site_Party, pair: string) -> string {
	switch q.scope.kind {
	// A search answers with pairs, since either end may be what matched.
	case .All: return is_search ? pair : q.filter == .All && app.is_system ? SYSTEM_ID : app.id
	case .System: if app.is_system do return app.id
	case .App: if app.id == q.scope.id do return pair
	case .Site: if site.id == q.scope.id do return pair
	case .Pair: if pair == q.scope.id do return pair
	}
	return ""
}

@(private = "file")
group_of :: proc(groups: ^map[string]^Group, order: ^[dynamic]string, key: string, app: App_Party) -> ^Group {
	g := groups[key]
	if g == nil {
		g = new(Group)
		g.app = key == SYSTEM_ID ? {SYSTEM_ID, OS_NAME, true, nil} : app
		groups[key] = g
		append(order, key)
	}
	if g.app.icon == nil && key != SYSTEM_ID do g.app.icon = app.icon
	return g
}

app_clone :: proc(a: App_Party, allocator := context.allocator) -> App_Party {
	return {strings.clone(a.id, allocator), strings.clone(a.name, allocator), a.is_system, a.icon}
}

// Whether every word is somewhere in what a connection is known by.
flow_matches :: proc(words: []string, f: ^Flow, app: App_Party, site: Site_Party) -> bool {
	port: [8]u8
	hay := strings.to_lower(strings.join({app.name, f.program.file_name, site.name, flow_place(f), address_text(f.remote), port_text(port[:], f.remote_port), f.owner.organization}, " "))
	for w in words do if !strings.contains(hay, w) do return false
	return true
}

@(private = "file")
port_text :: proc(buf: []u8, port: u16) -> string {
	i, v := len(buf), int(port)
	for {
		i -= 1
		buf[i] = '0' + u8(v % 10)
		v /= 10
		if v == 0 do return string(buf[i:])
	}
}

// Known rows keep their place and new ones join below them, above the system, so nothing slides from under the pointer.
// `order` belongs to the caller, and is empty for a new question.
board_arrange :: proc(b: ^Board, order: ^[dynamic]string) {
	places := make(map[string]int, len(order), context.temp_allocator)
	for id, i in order do places[id] = i
	Ranked :: struct { rank, index: int }
	ranks := make([]Ranked, len(b.lines), context.temp_allocator)
	for line, i in b.lines {
		rank, is_known := places[line.id]
		ranks[i] = {line.id == SYSTEM_ID ? max(int) : is_known ? rank : len(order), i}
	}
	slice.sort_by(ranks, proc(x, y: Ranked) -> bool { return x.rank != y.rank ? x.rank < y.rank : x.index < y.index })
	sorted := make([]Line, len(b.lines), context.temp_allocator)
	for r, i in ranks do sorted[i] = b.lines[r.index]
	copy(b.lines, sorted)

	// Those that are gone for now keep their place in case they come back.
	present := make(map[string]bool, len(b.lines), context.temp_allocator)
	next := make([dynamic]string, 0, len(b.lines) + len(order))
	for line in b.lines {
		present[line.id] = true
		append(&next, strings.clone(line.id))
	}
	for id in order {
		if !present[id] && len(next) < 1_000 do append(&next, id)
		else do delete(id)
	}
	delete(order^)
	order^ = next
}

// Every connection between the same two ends, oldest first.
siblings_of :: proc(s: ^Store, f: ^Flow, allocator := context.allocator) -> []u64 {
	list := make([dynamic]u64, allocator)
	app, site := app_of(f.program).id, site_of(f).id
	for other in s.flows do if app_of(other.program).id == app && site_of(other).id == site do append(&list, other.id)
	return list[:]
}

TRACE_BARS :: 64

// One connection from its first moment to its last. Without a recorded rhythm there is one step in the middle: how much is
// known, when isn't.
flow_bars :: proc(f: ^Flow, now: Moment) -> (bars: [TRACE_BARS]Bar, axis: Axis) {
	last := len(f.activity.samples) > 0 ? f64(f.activity.samples[len(f.activity.samples) - 1].offset) : 0
	length := max((f.state == .Active ? now : flow_end(f)) - f.started, last, 0.001)
	axis = {f.started, length / TRACE_BARS}
	out, inn: [TRACE_BARS]u64
	if len(f.activity.samples) == 0 {
		out[TRACE_BARS / 2], inn[TRACE_BARS / 2] = f.out, f.inn
	} else {
		for s in f.activity.samples {
			i := clamp(int(f64(s.offset) / length * TRACE_BARS), 0, TRACE_BARS - 1)
			out[i] += s.out
			inn[i] += s.inn
		}
	}
	for &b, i in bars do b = {bar_height(out[i]), bar_height(inn[i])}
	return
}
