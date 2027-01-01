package ice

import "core:fmt"
import "core:slice"
import "core:strings"
import "core:thread"

// Decides what is news, and when to tell it.
//
// The same finding comes back with every new connection of an app. Told each time, nobody would read them any more. So each
// is told once, what comes together is told together, and there is a pause after every notification.

NOTICE_GATHERS :: 2.0 // what belongs together rarely comes in the same moment
NOTICE_PAUSE :: 60.0
NOTICE_WAITING_MAX :: 100
NOTICE_TOLD_MAX :: 1_000
DAY :: 86_400.0

Waiting :: struct {
	key, app, app_name, place: string, // owned
	flag:  Flag,
	flow:  u64,
	began, came: Moment,
	is_serious: bool,
}

Notices :: struct {
	waiting: [dynamic]Waiting,
	rests:   Moment, // not before this
}

Notice :: struct {
	id, title, body: string,
	is_serious: bool,
	flow:       u64, // 0 when it is about more than one app. Then the list is the place to go
	flag:       Flag,
}

notices_free :: proc(n: ^Notices) {
	for &w in n.waiting do waiting_free(&w)
	delete(n.waiting)
}

@(private = "file")
waiting_free :: proc(w: ^Waiting) { delete(w.key); delete(w.app); delete(w.app_name); delete(w.place) }

// What a warning says about a place, and not about the app, is news again at the next place.
@(private = "file")
notice_key :: proc(flag: Flag, app, site: string, is_serious: bool) -> string {
	return strings.concatenate({flag_code(flag), "|", app, "|", flag == .Harmful || flag == .Secret_Sent ? site : "", "|", is_serious ? "serious" : ""}, context.temp_allocator)
}

notices_add :: proc(e: ^Explorer, f: ^Flow, now: Moment) {
	c := e.control
	level := notice_level(c.prefs)
	if level == .Nothing do return
	for flag in f.flags {
		if !is_worth_a_look(flag, f) do continue
		app := app_of(f.program)
		if store_is_muted(e.store, flag, app.id) do continue
		is_serious := finding_severity(f, flag) == .Serious
		if level == .Serious && !is_serious do continue
		key := notice_key(flag, app.id, site_of(f).id, is_serious)
		if !is_news(c.prefs.told, key, is_serious, now) do continue
		is_known := false
		for w in c.notices.waiting do if w.key == key do is_known = true
		if is_known do continue
		if len(c.notices.waiting) >= NOTICE_WAITING_MAX { waiting_free(&c.notices.waiting[0]); ordered_remove(&c.notices.waiting, 0) }
		place := fmt.tprintf("%s %s", f.is_inbound ? "from" : "to", flow_destination(f))
		append(&c.notices.waiting, Waiting{strings.clone(key), strings.clone(app.id), strings.clone(app.name), strings.clone(place), flag, f.id, f.started, now, is_serious})
	}
}

@(private = "file")
is_news :: proc(told: []Told, key: string, is_serious: bool, now: Moment) -> bool {
	// Either way: a clock that is set back must not silence anything for long.
	for t in told do if t.key == key do return abs(now - t.at) >= (is_serious ? DAY : 7 * DAY)
	return true
}

// When the next notification is due, 0 when there is nothing to tell.
notices_due :: proc(n: ^Notices) -> Moment {
	if len(n.waiting) == 0 do return 0
	first := n.waiting[0].came
	for w in n.waiting do first = min(first, w.came)
	return max(first + NOTICE_GATHERS, n.rests)
}

// Everything that waits, in one notification. From now on it counts as told.
notices_take :: proc(e: ^Explorer, now: Moment) -> (notice: Notice, ok: bool) {
	n := &e.control.notices
	if len(n.waiting) == 0 do return
	p := e.control.prefs
	told := make([dynamic]Told, context.temp_allocator)
	for w in n.waiting do append(&told, Told{w.key, now})
	outer: for t in p.told {
		if abs(now - t.at) >= 7 * DAY || len(told) >= NOTICE_TOLD_MAX do continue
		for w in n.waiting do if w.key == t.key do continue outer
		append(&told, t)
	}
	p.told = told[:]
	prefs_set(e, p)
	n.rests = now + NOTICE_PAUSE

	// One line for each app, the way the window shows it, with the worst that was found.
	worst := make([dynamic]Waiting, context.temp_allocator)
	slice.sort_by(n.waiting[:], proc(a, b: Waiting) -> bool {
		if a.is_serious != b.is_serious do return a.is_serious
		return a.came != b.came ? a.came < b.came : a.app_name < b.app_name
	})
	add: for w in n.waiting {
		for k in worst do if k.app == w.app do continue add
		append(&worst, w)
	}
	t := context.temp_allocator
	first := worst[0]
	notice = {id = strings.clone(first.key, t), is_serious = first.is_serious}
	if len(worst) == 1 {
		notice.title, notice.flow, notice.flag = words_reason(first.flag), first.flow, first.flag
		subject := flag_home(first.flag) == .Started ? first.app_name : fmt.tprintf("%s, %s", first.app_name, first.place)
		notice.body = strings.concatenate({subject, "\n", words_explanation(first.flag, first.app_name)}, t)
	} else {
		notice.title = fmt.tprintf("%s to look at", words_count(len(worst), "app"))
		b := strings.builder_make(t)
		shown := len(worst) > 4 ? 3 : len(worst)
		for w, i in worst[:shown] {
			if i > 0 do strings.write_byte(&b, '\n')
			fmt.sbprintf(&b, "%s: %s", w.app_name, words_reason(w.flag))
		}
		if len(worst) > shown do fmt.sbprintf(&b, "\nAnd %d more", len(worst) - shown)
		notice.body = strings.to_string(b)
	}
	for &w in n.waiting do waiting_free(&w)
	clear(&n.waiting)
	return notice, true
}

// The reader said that this is fine.
notices_drop :: proc(c: ^Control, flag: Flag, app: string) {
	#reverse for &w, i in c.notices.waiting do if w.flag == flag && w.app == app { waiting_free(&w); ordered_remove(&c.notices.waiting, i) }
}

notices_tick :: proc(e: ^Explorer) {
	c := e.control
	due := notices_due(&c.notices)
	now := explorer_now(e)
	// While the system asks one thing after the other, a notification would be one too many.
	if due == 0 || c.setup.is_shown do return
	if now < due { wake_later(due - now); return }
	notice, ok := notices_take(e, now)
	// With its window in front, the reader sees it there.
	if ok && !c.is_demo && !app.is_in_front do notice_tell(notice)
}

@(private = "file")
Spoken :: struct { title, body: string }

// The system is told from a thread of its own, because it may take its time.
notice_tell :: proc(notice: Notice) {
	s := new(Spoken)
	s^ = {strings.clone(notice.title), strings.clone(notice.body)}
	t := thread.create_and_start_with_poly_data(s, proc(s: ^Spoken) {
		notice_show(s.title, s.body)
		delete(s.title); delete(s.body); free(s)
		free_all(context.temp_allocator)
	}, context, .Normal, true)
	if t == nil { delete(s.title); delete(s.body); free(s) }
}
