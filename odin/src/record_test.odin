package ice

import "base:intrinsics"
import "core:encoding/endian"
import "core:fmt"
import "core:hash"
import "core:math/rand"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"

NOON :: 1_800_000_000.0

@(private = "file")
talk_make :: proc(host := "api.example.com", ago := 0.0, state := Flow_State.Closed, requests := 0, size := 1_000) -> ^Flow {
	@(static) ids: u64 // only so that they differ. Each test has its own database
	f := flow_make(1_000_000 + intrinsics.atomic_add(&ids, 1), NOON - ago, "/Applications/Safari.app/Contents/MacOS/Safari", host)
	delete(f.program.name)
	f.program.name = strings.clone("Safari")
	f.state, f.out, f.inn = state, 10, 20
	if state != .Active do f.ended = f.started
	for i in 0 ..< requests do append(&f.exchanges, exchange_make(u64(i + 1), size, host))
	return f
}

@(private = "file")
exchange_make :: proc(id: u64, size: int, host := "api.example.com") -> (x: Exchange) {
	x.id, x.at, x.status = id, NOON, 200
	x.method, x.path, x.host = strings.clone("POST"), fmt.aprintf("/%d", id), strings.clone(host)
	x.request_body = make([]u8, size)
	for &b, i in x.request_body do b = u8(i * 31 + int(id))
	x.answer_body = slice.clone(transmute([]u8)fmt.tprintf("answer %d", id))
	return
}

@(private = "file")
lookup_make :: proc(name: string, ago: f64) -> ^Flow {
	f := talk_make(name, ago + 0.02)
	f.transport, f.remote, f.remote_port = .UDP, address_v4(192, 0, 2, 53), 53
	f.question = new_clone(Name_Question{id = 1, is_response = true, name = strings.clone(name), kind = strings.clone("A")})
	f.question.answers = slice.clone([]Name_Answer{{strings.clone(name), strings.clone("A"), strings.clone("203.0.113.10"), 60}})
	return f
}

@(private = "file")
Bench :: struct { folder, path: string, db: ^Database }

@(private = "file")
bench_make :: proc(t: ^testing.T, plainly := false) -> (b: Bench) {
	b.folder = folder_make(t)
	b.path = strings.concatenate({b.folder, RECORD_FILE})
	problem: string
	b.db, _, problem = database_open(b.path, plainly = plainly)
	testing.expect_value(t, problem, "")
	return
}

@(private = "file")
bench_free :: proc(b: Bench) {
	database_close(b.db)
	folder_remove(b.folder)
	delete(b.path)
}

@(private = "file")
save_all :: proc(db: ^Database, flows: ..^Flow) -> bool {
	rows := make([]Database_Row, len(flows), context.temp_allocator)
	for f, i in flows do rows[i] = database_row(f)
	defer for row in rows do database_row_free(row)
	return database_save(db, rows)
}

@(private = "file")
hosts :: proc(db: ^Database, choice := ALL_TIME) -> []string {
	list := make([dynamic]string, context.temp_allocator)
	flows, _ := database_flows(db, choice)
	for f in flows do append(&list, flow_place(f))
	slice.sort(list[:])
	return list[:]
}

@(private = "file")
expect_hosts :: proc(t: ^testing.T, db: ^Database, choice: Database_Choice, wanted: ..string, loc := #caller_location) {
	slice.sort(wanted)
	got := hosts(db, choice)
	testing.expectf(t, slice.equal(got, wanted), "%v, not %v", got, wanted, loc = loc)
}

@(private = "file")
number :: proc(b: Bench, sql: string) -> int { return int(database_whole(b.db, sql)) }

@(private = "file")
searching :: proc(words: string) -> Database_Choice { return {to = 1e11, search = words} }

@(private = "file")
bytes_of :: proc(value: $T) -> string {
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, value)
	return string(bytes[:])
}

@(test)
what_was_said_is_kept_next_to_the_connection_and_comes_back_in_order :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f := talk_make(requests = 5)
	defer flow_discard(f)
	append(&f.chunks, Chunk{at = NOON, is_outbound = true, bytes = slice.clone(transmute([]u8)string("hello"))}, Chunk{at = NOON + 1, bytes = slice.clone(transmute([]u8)string("yes"))})
	testing.expect(t, save_all(b.db, f))
	flows, _ := database_flows(b.db, ALL_TIME)
	if !testing.expect_value(t, len(flows), 1) do return
	light := flows[0]
	testing.expect(t, light.is_abridged && len(light.exchanges) == 0 && len(light.chunks) == 0 && light.inn == 20)
	exchanges, chunks := database_contents(b.db, f.id, context.temp_allocator)
	testing.expect_value(t, len(exchanges), 5)
	light.exchanges, light.chunks, light.is_abridged = exchanges, chunks, false
	testing.expect(t, bytes_of(light^) == bytes_of(f^))
}

@(test)
a_connection_that_goes_on_is_written_again_without_what_was_said :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f := talk_make(state = .Active, requests = 2)
	defer flow_discard(f)
	save_all(b.db, f)
	testing.expect(t, sqlite_do(b.db.handle, "UPDATE contents SET place = 77 WHERE item = 1;"))
	// More bytes and one more request. The first two aren't touched.
	f.inn = 900
	append(&f.exchanges, exchange_make(3, 10))
	f.exchanges[2].is_unsaved = true
	row := database_row(f, false, false)
	defer database_row_free(row)
	testing.expect(t, len(row.items) == 1 && database_save(b.db, {row}))
	testing.expect_value(t, number(b, "SELECT place FROM contents WHERE item = 1;"), 77)
	testing.expect_value(t, number(b, "SELECT count(*) FROM contents;"), 3)
	expect_hosts(t, b.db, searching("safari"), "api.example.com")
	// Its answer goes where the question is.
	f.exchanges[2].status = 404
	again := database_row(f, false, false)
	defer database_row_free(again)
	database_save(b.db, {again})
	exchanges, _ := database_contents(b.db, f.id, context.temp_allocator)
	testing.expect(t, len(exchanges) == 3 && exchanges[2].status == 404)
}

@(test)
what_cant_be_written_is_heard_of_and_nothing_of_it_is_half_there :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f, other := talk_make(requests = 5), talk_make("other.example")
	defer { flow_discard(f); flow_discard(other) }
	sqlite_do(b.db.handle, "CREATE TRIGGER full BEFORE INSERT ON contents WHEN NEW.place = 2 BEGIN SELECT RAISE(FAIL, 'disk is full'); END;")
	testing.expect(t, !save_all(b.db, other, f))
	err, problem := database_take_error(b.db)
	testing.expect(t, err == .Failed && strings.contains(problem, "disk is full"))
	testing.expect_value(t, number(b, "SELECT (SELECT count(*) FROM contents) + (SELECT count(*) FROM flows) + (SELECT count(*) FROM hourly_totals);"), 0)
	sqlite_do(b.db.handle, "DROP TRIGGER full;")
	testing.expect(t, save_all(b.db, other, f))
	expect_hosts(t, b.db, ALL_TIME, "api.example.com", "other.example")
}

@(test)
when_what_was_said_takes_too_much_room_the_oldest_go :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 9)
	flows: [60]^Flow
	defer for f in flows do flow_discard(f)
	for &f, i in flows {
		f = talk_make(fmt.tprintf("site%d.example", i), f64(i) * 60, requests = 1, size = 100_000)
		for &v in f.exchanges[0].request_body do v = u8(rand.uint32())
	}
	flows[58].flags = {.Odd_Place} // worth a look
	flows[59].state, flows[59].ended, flows[59].last_moved = .Active, 0, NOON
	testing.expect(t, save_all(b.db, ..flows[:]))
	database_prune(b.db, NOON, 1_000, 50 << 20)
	testing.expect_value(t, database_count(b.db, ALL_TIME), 60)
	testing.expect_value(t, database_kept_since(b.db), 0)

	database_prune(b.db, NOON, 1_000, 2 << 20)
	kept := database_count(b.db, ALL_TIME) - 2
	testing.expectf(t, kept >= 10 && kept <= 20, "%d", kept)
	left, _ := database_flows(b.db, ALL_TIME)
	for f, i in left[:kept] do testing.expect(t, f.id == flows[i].id && f.is_abridged)
	testing.expect_value(t, database_count_contents(b.db, flows[58].id), 1)
	// From then on everything is there.
	testing.expect_value(t, database_kept_since(b.db), flows[kept].started)
	// The room is free again, and the file gets smaller.
	for _ in 0 ..< 5 do database_prune(b.db, NOON, 1_000, 2 << 20)
	testing.expect(t, number(b, "PRAGMA page_count;") * number(b, "PRAGMA page_size;") < 4 << 20)
	// What was said goes with its connection.
	testing.expect(t, database_forget_flows(b.db))
	testing.expect_value(t, number(b, "SELECT count(*) FROM contents;"), 0)
	testing.expect_value(t, database_kept_since(b.db), 0)
}

@(test)
opening_waits_for_whoever_is_writing :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f := talk_make()
	defer flow_discard(f)
	save_all(b.db, f)
	testing.expect(t, sqlite_do(b.db.handle, "BEGIN EXCLUSIVE; UPDATE flows SET bytes_in = 1;"))
	other := thread.create_and_start_with_poly_data(b.db, proc(db: ^Database) {
		time.sleep(200 * time.Millisecond)
		sqlite_do(db.handle, "COMMIT;")
	})
	second, err, _ := database_open(b.path)
	thread.join(other)
	thread.destroy(other)
	defer database_close(second)
	if testing.expect_value(t, err, Database_Error.None) do testing.expect_value(t, database_count(second, ALL_TIME), 1)
}

@(test)
a_damaged_file_is_put_aside_and_the_settings_come_along :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	garbage := strings.concatenate({b.folder, "garbage"}, context.temp_allocator)
	_ = os.write_entire_file(garbage, "this was a database once, and then it was not, which happens to the best of them")
	_, err, _ := database_open(garbage)
	testing.expect_value(t, err, Database_Error.Damaged)
	fresh, problem := expect_start_over(t, garbage)
	testing.expect_value(t, problem, "")
	f := talk_make()
	defer flow_discard(f)
	testing.expect(t, save_all(fresh, f) && database_count(fresh, ALL_TIME) == 1 && os.exists(strings.concatenate({garbage, ".damaged"}, context.temp_allocator)))
	database_close(fresh)

	// Broken while it was in use: whatever can still be read of the settings is there again.
	database_put(b.db, "a rule", "no cookies")
	database_add_baselines(b.db, {{"app", "Example.com"}}, NOON)
	save_all(b.db, f)
	database_close(b.db)
	b.db, problem = expect_start_over(t, b.path)
	kept, _ := database_take(string, b.db, "a rule", context.temp_allocator)
	testing.expect_value(t, kept, "no cookies")
	known := database_baselines(b.db, context.temp_allocator)
	testing.expect(t, len(known) == 1 && known[0] == Baseline{"app", "example.com"})
	testing.expect_value(t, database_count(b.db, ALL_TIME), 0)
}

@(private = "file")
expect_start_over :: proc(t: ^testing.T, path: string) -> (db: ^Database, problem: string) {
	err: Database_Error
	db, err, problem = database_start_over(path)
	testing.expect_value(t, err, Database_Error.None)
	return
}

@(test)
damage_in_the_middle_never_crashes_and_is_noticed_when_writing :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	flows: [800]^Flow
	defer for f in flows do flow_discard(f)
	for &f, i in flows do f = talk_make(fmt.tprintf("site%d.example", i), f64(i))
	save_all(b.db, ..flows[:])
	database_close(b.db)
	bytes, _ := os.read_entire_file(b.path, context.temp_allocator)
	for at := 4_096 * 3; at + 4_096 <= len(bytes); at += 4_096 do slice.fill(bytes[at:][:4_096], 0xaa)
	file_replace(b.path, bytes)
	err: Database_Error
	b.db, err, _ = database_open(b.path)
	if err == .None {
		save_all(b.db, ..flows[:50])
		err, _ = database_take_error(b.db)
		database_close(b.db)
	}
	testing.expect_value(t, err, Database_Error.Damaged)
	b.db, _ = expect_start_over(t, b.path)

	// Any few bytes changed anywhere: it opens or it doesn't, and what comes out of it can be.
	save_all(b.db, ..flows[:60])
	database_close(b.db)
	good, _ := os.read_entire_file(b.path, context.allocator)
	defer delete(good)
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 12)
	for _ in 0 ..< 60 {
		bad := slice.clone(good, context.temp_allocator)
		for _ in 0 ..< 200 do bad[100 + rand.int_max(len(bad) - 100)] = u8(rand.uint32())
		file_replace(b.path, bad)
		if db, open_err, _ := database_open(b.path); open_err == .None {
			found, _ := database_flows(db, ALL_TIME)
			for f in found do testing.expect(t, f.last_moved >= f.started && len(f.activity.samples) <= SAMPLES_MAX + 1)
			database_totals(db, 0, 1e11)
			database_flows(db, searching("site"))
			save_all(db, flows[0])
			database_prune(db, NOON, 10)
			database_close(db)
		}
		for end in ([?]string{"-wal", "-shm"}) do os.remove(strings.concatenate({b.path, end}, context.temp_allocator))
		free_all(context.temp_allocator)
	}
	b.db, _ = expect_start_over(t, b.path)
}

@(test)
only_its_owner_can_read_the_record_and_the_files_next_to_it :: proc(t: ^testing.T) {
	when ODIN_OS != .Windows {
		b := bench_make(t)
		defer bench_free(b)
		database_close(b.db)
		// One that somebody left open to others.
		for end in ([?]string{"", "-wal", "-shm"}) do _ = os.write_entire_file(strings.concatenate({b.path, end}, context.temp_allocator), "", os.Permissions{.Read_User, .Write_User, .Read_Group, .Read_Other})
		b.db, _, _ = database_open(b.path)
		f := talk_make()
		defer flow_discard(f)
		save_all(b.db, f)
		for end in ([?]string{"", "-wal", "-shm"}) {
			info, err := os.stat(strings.concatenate({b.path, end}, context.temp_allocator), context.temp_allocator)
			testing.expectf(t, err == nil && info.mode & os.Permissions_All == PRIVATE, "%s: %v", end, info.mode)
		}
	}
}

@(test)
who_only_reads_changes_nothing_and_makes_nothing :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f := talk_make()
	defer flow_discard(f)
	save_all(b.db, f)
	reader, err, _ := database_open(b.path, true)
	testing.expect_value(t, err, Database_Error.None)
	testing.expect_value(t, database_count(reader, ALL_TIME), 1)
	testing.expect(t, !save_all(reader, f) && !database_forget_flows(reader))
	database_take_error(reader)
	// It sees what is written meanwhile.
	other := talk_make("other.example")
	defer flow_discard(other)
	save_all(b.db, other)
	expect_hosts(t, reader, ALL_TIME, "api.example.com", "other.example")
	database_close(reader)
	nowhere := strings.concatenate({b.folder, "nowhere"}, context.temp_allocator)
	problem: string
	_, err, problem = database_open(nowhere, true)
	testing.expect(t, err == .Missing && strings.contains(problem, "Open Ice once") && !os.exists(nowhere))
	// A file from a later Ice is left as it is.
	sqlite_do(b.db.handle, "PRAGMA user_version = 9;")
	_, err, _ = database_open(b.path)
	testing.expect_value(t, err, Database_Error.Newer)
}

@(test)
lookups_that_led_nowhere_are_forgotten_after_an_hour :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	H :: 3_600.0
	page, used, idle, recent, odd := talk_make("example.com", 5 * H), lookup_make("example.com", 5 * H), lookup_make("idle.example", 5 * H), lookup_make("recent.example", H / 2), lookup_make("odd.example", 5 * H)
	odd.flags = {.Odd_Place}
	defer for f in ([?]^Flow{page, used, idle, recent, odd}) do flow_discard(f)
	save_all(b.db, page, used, idle, recent, odd)
	// Written again later, as happens when more is learned about it.
	save_all(b.db, used)
	expect_hosts(t, b.db, searching("idle"), "idle.example")
	database_prune(b.db, NOON, 100)
	expect_hosts(t, b.db, ALL_TIME, "example.com", "example.com", "recent.example", "odd.example")
	expect_hosts(t, b.db, searching("idle"))
	found := database_lookup(b.db, page)
	testing.expect(t, found != nil && found.id == used.id)
}

@(test)
the_limit_counts_connections_and_not_lookups :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	flows: [24]^Flow
	defer for f in flows do flow_discard(f)
	for &f, i in flows do f = i < 4 ? talk_make(fmt.tprintf("site%d.example", i), f64(i) * 360) : lookup_make(fmt.tprintf("name%d.example", i), f64(i) * 36)
	save_all(b.db, ..flows[:])
	database_prune(b.db, NOON, 3)
	testing.expect_value(t, database_count(b.db, ALL_TIME), 23)
	expect_hosts(t, b.db, searching("site3"))
}

@(test)
a_search_follows_the_names_with_the_index_and_without :: proc(t: ^testing.T) {
	for plainly in ([?]bool{false, true}) {
		b := bench_make(t, plainly)
		page, other := talk_make("before.example"), talk_make("other.example", 5, requests = 1)
		other.is_read = true
		defer { flow_discard(page); flow_discard(other); bench_free(b) }
		testing.expect(t, b.db.has_index != plainly)
		save_all(b.db, page, other)
		delete(page.host)
		page.host = strings.clone("after.example")
		save_all(b.db, page)
		expect_hosts(t, b.db, searching("before"))
		expect_hosts(t, b.db, searching("AFTER saf"), "after.example")
		expect_hosts(t, b.db, searching("203.0.113.10"), "after.example", "other.example")
		expect_hosts(t, b.db, searching("post"), "other.example")
		// Nothing in it is a command.
		for odd in ([?]string{"\"", "a OR b*", "NEAR(", "app:safari", "'; DROP TABLE flows", "%_"}) do expect_hosts(t, b.db, searching(odd))
		err, _ := database_take_error(b.db)
		testing.expect_value(t, err, Database_Error.None)
		// Another SQLite, which has the other kind: the index is made again.
		database_close(b.db)
		b.db, _, _ = database_open(b.path, plainly = !plainly)
		expect_hosts(t, b.db, searching("after"), "after.example")
	}
}

@(test)
bytes_count_in_the_hour_they_moved_and_only_once :: proc(t: ^testing.T) {
	b, one_go := bench_make(t), bench_make(t)
	defer { bench_free(b); bench_free(one_go) }
	long := talk_make("sync.example", 3 * 3_600, .Active)
	defer flow_discard(long)
	long.out, long.inn = 0, 0
	for hour in 0 ..< 3 do for minute in ([?]f64{1, 20, 40}) {
		offset := f64(hour) * 3_600 + minute * 60
		activity_add(&long.activity, offset, 10, 100)
		long.out += 10
		long.inn += 100
		long.last_moved = long.started + offset
		if hour < 2 { save_all(b.db, long); save_all(b.db, long) }
	}
	save_all(b.db, long)
	save_all(one_go.db, long)
	hours, same := database_hours(b.db, 0, 100), database_hours(one_go.db, 0, 100)
	out, inn: u64
	n := 0
	for h in hours { out += h.out; inn += h.inn; n += h.connections }
	testing.expect(t, out == 90 && inn == 900 && n == 1 && len(hours) >= 3 && hours[len(hours) - 1].connections == 1)
	if testing.expect_value(t, len(same), len(hours)) do for h, i in hours do testing.expect(t, h.first == same[i].first && h.inn == same[i].inn)
}

@(test)
a_better_name_takes_along_what_was_counted_under_the_old_one :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	page, other := talk_make("", 3_600), talk_make("other.example", 3_600)
	defer { flow_discard(page); flow_discard(other) }
	save_all(b.db, page, other)
	page.host, page.inn, page.state = strings.clone("example.com"), 50, .Blocked
	save_all(b.db, page)
	rows := database_totals(b.db, 0, 1e11)
	testing.expect_value(t, len(rows), 2)
	for r in rows do if r.destination != "other.example" {
		testing.expect(t, r.destination == "example.com" && r.inn == 50 && r.out == 10 && r.connections == 1 && r.blocked == 1)
	}
}

@(test)
totals_outlive_their_connections_which_are_never_counted_twice :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	H :: 3_600.0
	flows: [9]^Flow
	defer for f in flows do flow_discard(f)
	for i in 0 ..< 6 do flows[i] = talk_make(fmt.tprintf("site%d.example", i), (f64(i) * 10 + 1) * H)
	long, odd := talk_make("sync.example", 55 * H, .Active), talk_make("odd.example", 50 * H)
	long.last_moved = NOON
	odd.flags = {.Odd_Place}
	flows[6], flows[7], flows[8] = long, odd, lookup_make("odd.example", 50 * H)
	save_all(b.db, ..flows[:])
	testing.expect_value(t, database_kept_since(b.db), 0)
	database_prune(b.db, NOON, 2)
	// The latest two, the one still talking, and what is worth a look with its lookup.
	expect_hosts(t, b.db, ALL_TIME, "site0.example", "site1.example", "sync.example", "odd.example", "odd.example")
	testing.expect_value(t, database_kept_since(b.db), flows[2].started)
	long.inn += 5
	save_all(b.db, long)
	inn: u64
	n := 0
	for r in database_totals(b.db, 0, 1e11) { inn += r.inn; n += r.connections }
	testing.expect(t, inn == 6 * 20 + 25 + 20 + 20 && n == 9)
	database_prune(b.db, NOON + 6 * 86_400, 2)
	expect_hosts(t, b.db, searching("odd"))
}

@(test)
what_was_known_before_comes_from_the_totals :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	H :: 3_600.0
	flows := [?]^Flow{talk_make("example.com", 60 * H), talk_make("www.example.com", 40 * H), talk_make("late.example", H), lookup_make("asked.example", 60 * H), talk_make("example.com", 0)}
	defer for f in flows do flow_discard(f)
	save_all(b.db, ..flows[:4])
	known, ok := database_known_before(b.db, NOON - 24 * H)
	testing.expect(t, ok && len(known) == 1 && known[known_key(program_app_key(flows[0].program), "site:example.com")])
	_, ok = database_known_before(b.db, NOON - 50 * H)
	testing.expect(t, !ok) // on the first morning everything would be new
	database_prune_totals(b.db, NOON, 2)
	rows := database_totals(b.db, 0, 1e11)
	testing.expect_value(t, len(rows), 2)
	save_all(b.db, flows[4])
	testing.expect_value(t, database_hours(b.db, 0, 1)[0].site.name, "example.com")
}

// ── The record as Ice uses it ──

@(private = "file")
Desk :: struct { s: ^Store, r: Record, next: u64 }
@(private = "file")
desk_open :: proc(folder: string) -> (d: Desk) {
	d.s = store_make()
	d.r = record_open(folder, d.s, &d.next)
	return
}
@(private = "file")
desk_close :: proc(t: ^testing.T, d: ^Desk) {
	testing.expect(t, record_close(&d.r, d.s))
	store_free(d.s)
}
@(private = "file")
wait_until_written :: proc(t: ^testing.T, d: ^Desk, wanted: int) {
	for _ in 0 ..< 500 {
		if db := record_reading(&d.r); db != nil && database_count(db, ALL_TIME) >= wanted do return
		time.sleep(10 * time.Millisecond) // another thread writes, and says nothing about it
	}
	testing.fail_now(t, "nothing was written")
}

@(test)
the_record_comes_back_with_everything_that_was_seen :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	now := now_moment()
	id: u64
	{
		d := desk_open(folder)
		id = d.next + 1
		for i in 0 ..< 3 {
			store_apply(d.s, flow_make(id + u64(i), now - 100 + f64(i)))
			store_apply(d.s, Flow_Moved{id + u64(i), now - 50, 1_000, 2_000})
		}
		store_apply(d.s, Flow_Read{id, exchange_make(7, 400)})
		store_apply(d.s, Flow_Closed{id, now - 40})
		testing.expect(t, record_due(&d.r, d.s, 5) > 0) // not after every connection
		record_save(&d.r, d.s, 0)
		testing.expect(t, record_due(&d.r, d.s, 0) < 0)
		record_add_baselines(&d.r, {{"tool", "example.com"}, {"tool", "Example.com"}})
		desk_close(t, &d) // the other two are still open
	}
	d := desk_open(folder)
	defer desk_close(t, &d)
	testing.expect(t, d.next >= id + 2)
	if !testing.expect_value(t, len(d.s.flows), 3) do return
	for f in d.s.flows do testing.expect(t, f.host == "example.com" && f.out == 1_000 && f.inn == 2_000 && f.state == .Closed && len(f.activity.samples) == 1 && f.owner == owner_of(f.remote))
	first := d.s.flows[0]
	testing.expect(t, first.id == id && first.ended == now - 40 && first.is_abridged && len(first.exchanges) == 0)
	testing.expect(t, record_fill(&d.r, d.s, first) && len(first.exchanges) == 1 && len(first.exchanges[0].request_body) == 400 && !first.is_abridged)
	testing.expect(t, first.program.path == "/usr/bin/tool" && first.program.command == "tool --now")
	known := record_baselines(&d.r)
	testing.expect(t, len(known) == 1 && known[0] == Baseline{"tool", "example.com"})
}

@(test)
a_damaged_record_costs_the_connections_and_not_the_rules :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	{
		d := desk_open(folder)
		p := Preferences{firewall = {mode = .Lockdown, rules = {{name = "No cookies", is_on = true}}}, pins = {{path = "/bin/a", sha256 = "aa"}}}
		preferences_write(folder, &p)
		store_apply(d.s, flow_make(d.next + 1, now_moment() - 10))
		desk_close(t, &d)
	}
	_ = os.write_entire_file(strings.concatenate({folder, RECORD_FILE}, context.temp_allocator), "nothing that anybody could read as a database, not even with a lot of good will")
	d := desk_open(folder)
	defer desk_close(t, &d)
	testing.expect(t, len(d.s.flows) == 0 && d.r.path != "" && record_problem(&d.r) == "")
	p, is_known := preferences_read(folder)
	defer wire_free(&p)
	testing.expect(t, is_known && p.firewall.mode == .Lockdown && len(p.firewall.rules) == 1 && p.pins[0].path == "/bin/a")
}

@(test)
damage_while_ice_runs_starts_a_new_record_with_what_is_in_memory :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	d := desk_open(folder)
	defer desk_close(t, &d)
	for i in 0 ..< 400 do store_apply(d.s, flow_make(d.next + 1 + u64(i), now_moment() - 10, host = fmt.tprintf("site%d.example", i)))
	record_save(&d.r, d.s, 0)
	wait_until_written(t, &d, 400)
	database_close(d.r.reading)
	d.r.reading = nil
	path := strings.concatenate({folder, RECORD_FILE}, context.temp_allocator)
	raw, _ := sqlite_open(path, SQLITE_READ_WRITE)
	// Written by somebody else, so that Ice reads all of it again, and then broken on the disk.
	testing.expect(t, sqlite_do(raw, "UPDATE flows SET last = last + 1; PRAGMA wal_checkpoint(TRUNCATE);"))
	sqlite_close(raw)
	file, _ := os.open(path, {.Read, .Write})
	size, _ := os.file_size(file)
	junk: [4_096]u8 = 0xaa
	for at := i64(4_096 * 2); at < size; at += 4_096 do os.write_at(file, junk[:], at)
	os.close(file)
	store_apply(d.s, Flow_Moved{d.next + 1, now_moment(), 5, 5})
	store_apply(d.s, Flow_Read{d.next + 1, exchange_make(1, 40)})
	record_save(&d.r, d.s, 0)
	for _ in 0 ..< 500 {
		if os.exists(strings.concatenate({path, ".damaged"}, context.temp_allocator)) do break
		time.sleep(10 * time.Millisecond)
	}
	// Ice saves again and again. The first save after the writer noticed has everything in it, and nobody says which one that is.
	for _ in 0 ..< 1_000 {
		record_save(&d.r, d.s, 0)
		if db := record_reading(&d.r); db != nil && database_count(db, ALL_TIME) >= 400 do return
		time.sleep(10 * time.Millisecond)
	}
	testing.expect(t, false, "the new record never had everything in it")
}

@(test)
what_was_said_leaves_the_memory_once_it_is_written_and_over :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	d := desk_open(folder)
	defer desk_close(t, &d)
	now := now_moment()
	// 48 MB in twelve, of which the first is still open.
	for i in 1 ..= u64(12) {
		store_apply(d.s, flow_make(d.next + i, now - 100 + f64(i)))
		store_apply(d.s, Flow_Read{d.next + i, exchange_make(i, 4 << 20)})
		if i > 1 do store_apply(d.s, Flow_Closed{d.next + i, now})
	}
	testing.expect_value(t, record_due(&d.r, d.s, 0), 0) // so much isn't left waiting
	record_save(&d.r, d.s, 0)
	open, old, new := d.s.flows[0], d.s.flows[1], d.s.flows[11]
	for _ in 0 ..< 1_000 {
		if old.is_abridged do break
		time.sleep(10 * time.Millisecond) // another thread writes, and it is done some time after the first can read it
		record_save(&d.r, d.s, 0)
	}
	testing.expect(t, !open.is_abridged && old.is_abridged && len(old.exchanges) == 0 && !new.is_abridged)
	// The one that the reader opens comes back, and stays.
	testing.expect(t, record_fill(&d.r, d.s, old) && len(old.exchanges) == 1 && len(old.exchanges[0].request_body) == 4 << 20)
	record_save(&d.r, d.s, 0)
	testing.expect_value(t, len(old.exchanges), 1)
}

@(test)
what_is_cleared_is_gone_for_good :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	for round in 0 ..< 2 {
		d := desk_open(folder)
		testing.expect_value(t, len(d.s.flows), 0)
		if round == 0 {
			for i in u64(1) ..= 5 do store_apply(d.s, flow_make(d.next + i, now_moment() - 10))
			record_save(&d.r, d.s, 0)
			store_apply(d.s, Flow_Moved{d.next + 1, now_moment(), 1, 1})
			record_add_baselines(&d.r, {{"tool", "example.com"}})
			store_forget(d.s)
			record_forget_flows(&d.r)
		} else {
			testing.expect_value(t, len(record_baselines(&d.r)), 1)
		}
		desk_close(t, &d)
	}
}

@(test)
without_a_folder_that_can_be_written_ice_goes_on_and_says_so :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	// There is a file where the folder would have to be.
	file := strings.concatenate({folder, "file"}, context.temp_allocator)
	testing.expect(t, os.write_entire_file(file, "in the way") == nil)
	d := desk_open(strings.concatenate({file, "/"}, context.temp_allocator))
	defer desk_close(t, &d)
	testing.expect(t, record_problem(&d.r) != "" && record_reading(&d.r) == nil)
	store_apply(d.s, flow_make(1, now_moment()))
	record_save(&d.r, d.s, 0)
	testing.expect(t, len(d.s.flows) == 1 && len(d.s.unsaved) == 0)
}

@(test)
snapshots_come_back_and_say_what_is_new_since :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	now := now_moment()
	d := desk_open(folder)
	defer desk_close(t, &d)
	old := flow_make(d.next + 1, now - 100)
	old.program.sha256 = strings.clone("aa")
	store_apply(d.s, old)
	record_set_snapshot(&d.r, snapshot_make("before", d.s.flows[:], now - 50))
	record_set_snapshot(&d.r, snapshot_make("later", d.s.flows[:], now - 40))
	record_remove_snapshot(&d.r, "later")
	changed, fresh := flow_make(d.next + 2, now - 20, host = "new.example"), flow_make(d.next + 3, now - 10, path = "/opt/fresh", host = "example.com")
	changed.program.pid, changed.program.sha256 = 9, strings.clone("bb")
	fresh.program.starts_by = strings.clone("a login item")
	store_apply(d.s, changed)
	store_apply(d.s, fresh)
	record_save(&d.r, d.s, 0)
	wait_until_written(t, &d, 3)
	snapshots := database_snapshots(record_reading(&d.r))
	if !testing.expect_value(t, len(snapshots), 1) do return
	diff := snapshot_compare(snapshots[0], d.s.flows[:])
	testing.expect(t, diff.connections == 2 && len(diff.programs) == 1 && diff.programs[0].program.path == "/opt/fresh")
	testing.expect(t, len(diff.files) == 1 && diff.files[0].before == "aa" && len(diff.starters) == 1 && len(diff.places) == 2)
	testing.expect(t, diff.places[0].is_new_to_all && diff.places[0].place == "new.example" && !diff.places[1].is_new_to_all)
}

// 20,000 connections are more than a busy day. The limits are ten times what a slow computer takes, so they only catch what
// grows with everything there is.
@(test)
a_large_record_stays_quick :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	rows := make([]Database_Row, 1_000)
	defer delete(rows)
	last: ^Flow
	defer flow_discard(last)
	most: time.Duration
	for batch in 0 ..< 20 {
		for &row, i in rows {
			if last != nil do flow_discard(last)
			last = talk_make(fmt.tprintf("site%d.example", i % 300), f64(batch * 1_000 + i))
			row = database_row(last)
		}
		watch := time.tick_now()
		testing.expect(t, database_save(b.db, rows))
		most = max(most, time.tick_since(watch))
		for row in rows do database_row_free(row)
		free_all(context.temp_allocator)
	}
	testing.expectf(t, most < 5 * time.Second, "1,000 took %v", most)
	watch := time.tick_now()
	testing.expect_value(t, len(hosts(b.db, {to = 1e11, limit = 200})), 200)
	database_totals(b.db, 0, 1e11)
	testing.expect_value(t, database_count(b.db, searching("site299")), 60)
	testing.expectf(t, time.tick_since(watch) < 2 * time.Second, "%v", time.tick_since(watch))
}

// ── The record of an earlier Ice ──

// As that Ice wrote it.
@(private = "file")
Old_Writer :: struct { bytes: [dynamic]u8 }

@(private = "file")
put_number :: proc(w: ^Old_Writer, v: u64) {
	v := v
	for v >= 0x80 { append(&w.bytes, u8(v) | 0x80); v >>= 7 }
	append(&w.bytes, u8(v))
}

@(private = "file")
put_moment :: proc(w: ^Old_Writer, v: f64) {
	b: [8]u8
	endian.unchecked_put_u64le(b[:], transmute(u64)v)
	append(&w.bytes, ..b[:])
}

@(private = "file")
put_text :: proc(w: ^Old_Writer, s: string) { put_number(w, u64(len(s))); append(&w.bytes, ..transmute([]u8)s) }

@(private = "file")
put_address :: proc(w: ^Old_Writer, a: Address) {
	bytes := a.bytes
	append(&w.bytes, a.is_v6 ? 16 : 4)
	append(&w.bytes, ..bytes[:a.is_v6 ? 16 : 4])
}

@(private = "file")
flow_write :: proc(w: ^Old_Writer, f: ^Flow) {
	append(&w.bytes, FLOW_FORMAT)
	p := f.program
	for text in ([?]string{p.path, p.name, p.command, p.parents, p.parent, p.file_name}) do put_text(w, text)
	put_number(w, u64(max(0, p.pid)))
	put_moment(w, p.changed_at)
	put_text(w, f.host)
	for at in ([?]Moment{f.started, f.last_moved, flow_end(f), f.secured_at}) do put_moment(w, at)
	put_number(w, f.out); put_number(w, f.inn)
	put_moment(w, f.lookup.asked_at); put_moment(w, f.lookup.answered_at)
	put_address(w, f.lookup.server)
	put_number(w, u64(f.lookup.addresses))
	put_address(w, f.local); put_address(w, f.remote)
	put_number(w, u64(f.local_port)); put_number(w, u64(f.remote_port))
	bits: u64
	for is_set, i in ([?]bool{f.transport == .UDP, f.is_inbound, f.is_uncounted, f.was_open, f.greeting, p.is_system, .On_Schedule in f.flags}) do if is_set do bits |= 1 << uint(i)
	put_number(w, bits)
	put_moment(w, f64(f.activity.step))
	put_number(w, u64(len(f.activity.samples)))
	for s in f.activity.samples { put_moment(w, f64(s.offset)); put_number(w, s.out); put_number(w, s.inn) }
}

@(test)
the_record_of_an_earlier_ice_comes_along_once :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	file: [dynamic]u8
	defer delete(file)
	append(&file, RECORD_MAGIC)
	now := now_moment()
	for i in 0 ..< 3 {
		f := flow_make(1, now - 100) // all in the same moment, and none may take the place of another
		defer flow_discard(f)
		delete(f.host)
		f.host = fmt.aprintf("site%d.example", i)
		f.ended, f.out, f.inn = now - 40, 1_000, 2_000
		w: Old_Writer
		defer delete(w.bytes)
		flow_write(&w, f)
		head: [8]u8
		endian.unchecked_put_u32le(head[:], u32(len(w.bytes)))
		endian.unchecked_put_u32le(head[4:], hash.crc32(w.bytes[:]))
		append(&file, ..head[:])
		append(&file, ..w.bytes[:])
	}
	path := strings.concatenate({folder, "connections"}, context.temp_allocator)
	_ = os.write_entire_file(path, file[:len(file) - 5]) // the power went during the last one
	for _ in 0 ..< 2 {
		d := desk_open(folder)
		testing.expect(t, len(d.s.flows) == 2 && !os.exists(path))
		for f in d.s.flows do testing.expect(t, f.out == 1_000 && f.state == .Closed && f.ended == now - 40)
		testing.expect_value(t, database_count(record_reading(&d.r), ALL_TIME), 2)
		desk_close(t, &d)
	}
}

@(test)
noise_in_the_record_is_never_a_connection_that_cant_be :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 3)
	f := flow_make(1, 1_000)
	f.ended, f.last_moved = 1_010, 1_005
	activity_add(&f.activity, 1, 5, 6)
	defer flow_discard(f)
	w: Old_Writer
	defer delete(w.bytes)
	flow_write(&w, f)
	for _ in 0 ..< NOISE_ROUNDS {
		if back, ok := flow_read(damaged(w.bytes[:])); ok {
			testing.expect(t, back.ended >= back.started && back.started > 0 && len(back.activity.samples) <= SAMPLES_MAX)
			flow_discard(back)
		}
		flows := make([dynamic]^Flow, context.temp_allocator)
		record_old_read(damaged(transmute([]u8)string(RECORD_MAGIC)), &flows)
		for g in flows do flow_discard(g)
		free_all(context.temp_allocator)
	}
}
