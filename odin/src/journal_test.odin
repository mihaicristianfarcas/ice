package ice

import "core:math/rand"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"

@(private = "file")
Bench :: struct { folder: string, j: ^Journal }

@(private = "file")
bench_make :: proc(t: ^testing.T, bytes_max := 1 << 20) -> (b: Bench) {
	b.folder = folder_make(t)
	b.j = open(t, b.folder, bytes_max)
	return
}

@(private = "file")
open :: proc(t: ^testing.T, folder: string, bytes_max := 1 << 20) -> ^Journal {
	j, problem := journal_open(folder, bytes_max)
	testing.expect_value(t, problem, "")
	return j
}

@(private = "file")
bench_free :: proc(b: Bench) { journal_close(b.j); folder_remove(b.folder) }

@(private = "file")
add :: proc(j: ^Journal, from, count: int) {
	for i in from ..< from + count do journal_add(j, {Flow_Moved{u64(i), 1_000 + f64(i), 1, 2}})
}

// The numbers of what is in it, all of it done.
@(private = "file")
drain :: proc(j: ^Journal) -> []u64 {
	list := make([dynamic]u64, context.temp_allocator)
	for {
		batch := journal_next(j, 250) or_break
		for e in batch.events do if m, ok := e.(Flow_Moved); ok do append(&list, m.id)
		journal_done(j, batch.number)
		wire_free(&batch)
	}
	return list[:]
}

@(private = "file")
is_run :: proc(ids: []u64, from, count: int) -> bool {
	for id, i in ids do if id != u64(from + i) do return false
	return len(ids) == count
}

@(test)
a_batch_comes_again_until_it_is_done :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	add(b.j, 0, 600)
	testing.expect_value(t, journal_count(b.j), 600)
	first, _ := journal_next(b.j, 250)
	defer wire_free(&first)
	add(b.j, 600, 10)
	again, _ := journal_next(b.j, 40)
	defer wire_free(&again)
	testing.expect(t, first.number == again.number && len(first.events) == 250 && len(again.events) == 250)
	journal_done(b.j, first.number + 1) // not this one
	testing.expect_value(t, journal_count(b.j), 610)
	journal_done(b.j, first.number)
	journal_done(b.j, first.number)
	testing.expect_value(t, journal_count(b.j), 360)
	testing.expect(t, is_run(drain(b.j), 250, 360))
	_, ok := journal_next(b.j, 250)
	testing.expect(t, !ok && journal_count(b.j) == 0 && journal_lost(b.j) == 0)
	files, _ := os.read_all_directory_by_path(b.folder, context.temp_allocator)
	testing.expect_value(t, len(files), 0)
}

@(test)
everything_in_an_event_comes_through_the_journal :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f := flow_make(7, 1_000)
	defer flow_discard(f)
	journal_add(b.j, {f, Flow_Named{id = 7, host = "example.com"}, Flow_Said{7, {at = 1_001, bytes = []u8{1, 2, 3}}}})
	batch, ok := journal_next(b.j, 250)
	defer wire_free(&batch)
	if !testing.expect(t, ok && len(batch.events) == 3) do return
	back := batch.events[0].(^Flow)
	testing.expect(t, back.id == 7 && back.host == f.host && back.program.path == f.program.path && back.remote == f.remote)
	testing.expect(t, batch.events[1].(Flow_Named).host == "example.com" && slice.equal(batch.events[2].(Flow_Said).chunk.bytes, []u8{1, 2, 3}))
}

@(test)
a_service_that_starts_again_goes_on_where_the_window_was :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	add(b.j, 0, 300)
	batch, _ := journal_next(b.j, 100)
	journal_done(b.j, batch.number)
	wire_free(&batch)
	on_its_way, _ := journal_next(b.j, 50)
	defer wire_free(&on_its_way)
	add(b.j, 300, 20)
	journal_close(b.j)
	b.j = open(t, b.folder)
	testing.expect_value(t, journal_count(b.j), 220)
	// The window may have had this one when the service stopped. It has the same number, so the window can tell.
	same, _ := journal_next(b.j, 50)
	defer wire_free(&same)
	testing.expect_value(t, same.number, on_its_way.number)
	testing.expect(t, is_run(drain(b.j), 100, 220))
	when ODIN_OS != .Windows {
		add(b.j, 0, 1)
		info, _ := os.stat(strings.concatenate({b.folder, "events"}, context.temp_allocator), context.temp_allocator)
		testing.expect_value(t, info.mode & os.Permissions_All, PRIVATE)
	}
}

@(test)
a_full_journal_loses_the_oldest_and_counts_them :: proc(t: ^testing.T) {
	b := bench_make(t, 40_000)
	defer bench_free(b)
	add(b.j, 0, 5_000)
	size := file_length(strings.concatenate({b.folder, "events"}, context.temp_allocator)) + file_length(strings.concatenate({b.folder, "events.leaving"}, context.temp_allocator))
	left := journal_count(b.j)
	testing.expect(t, size <= 40_000 && left > 200 && left + journal_lost(b.j) == 5_000)
	// Also while a batch is on its way: that it is done says nothing about what came after.
	batch, _ := journal_next(b.j, 10)
	defer wire_free(&batch)
	add(b.j, 5_000, 5_000)
	left = journal_count(b.j)
	journal_done(b.j, batch.number)
	testing.expect_value(t, journal_count(b.j), left)
	testing.expect(t, is_run(drain(b.j), 10_000 - left, left))
	// One that is too large alone goes alone.
	add(b.j, 0, 1)
	large := make([]u8, 30_000, context.temp_allocator)
	testing.expect(t, !journal_add(b.j, {Flow_Said{1, {bytes = large}}}) && journal_count(b.j) == 1)
	journal_forget(b.j)
	testing.expect_value(t, journal_count(b.j), 0)
}

@(test)
a_journal_that_ends_in_the_middle_gives_everything_before_and_takes_more :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	add(b.j, 0, 20)
	path := strings.concatenate({b.folder, "events"}, context.temp_allocator)
	whole, _ := os.read_entire_file(path, context.temp_allocator)
	for cut in ([?]int{1, 7, 30, len(whole) - 30, len(whole) - 3}) {
		journal_close(b.j)
		_ = os.write_entire_file(path, whole[:cut])
		b.j = open(t, b.folder)
		n := journal_count(b.j)
		testing.expect(t, n < 20)
		add(b.j, n, 5)
		testing.expect(t, is_run(drain(b.j), 0, n + 5))
	}
}

@(test)
a_damaged_journal_never_breaks_the_service :: proc(t: ^testing.T) {
	b := bench_make(t)
	defer bench_free(b)
	f := flow_make(7, 1_000)
	defer flow_discard(f)
	journal_add(b.j, {f, Flow_Moved{7, 1_001, 1, 2}, Flow_Named{id = 7, host = "example.com"}})
	path, leaving := strings.concatenate({b.folder, "events"}), strings.concatenate({b.folder, "events.leaving"})
	defer { delete(path); delete(leaving) }
	good, _ := os.read_entire_file(path, context.allocator)
	defer delete(good)
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 21)
	for i in 0 ..< NOISE_ROUNDS / 20 { // each round goes to the disk
		journal_close(b.j)
		_ = os.write_entire_file(i % 2 == 0 ? path : leaving, damaged(good))
		b.j = open(t, b.folder)
		journal_add(b.j, {Flow_Moved{99, 1_001, 1, 2}})
		ids := drain(b.j)
		testing.expect(t, len(ids) > 0 && ids[len(ids) - 1] == 99)
		free_all(context.temp_allocator)
	}
}
