package ice

import "core:encoding/endian"
import "core:hash"
import "core:os"
import "core:strings"

// Keeps events on disk while no window is there to take them.
//
// Nothing goes before the window has said that it has it, so a crash on either side costs nothing. There are two files:
// what is being handed over, and what comes in meanwhile. When they are full the older one goes, because what happened last
// is what somebody will look for. It belongs to one thread at a time.
//
// A file begins with how far the window has it. Each event has its length and a sum in front, so when the power went in the
// middle of one, everything before it is still good.

JOURNAL_BATCH_BYTES :: 512 * 1024 // and one event more
@(private = "file")
MAGIC :: "ICEJRNL1"
@(private = "file")
HEAD :: 24 // the magic, the first number, and where the first event is that the window doesn't have

// `base` makes the numbers of batches: a batch is `base` and the place where it begins. So it keeps its number after a crash,
// and the window can tell that it had that one already.
@(private = "file")
Half :: struct { path: string, size: int, at: int, base: u64, count: int } // size 0: there is no file

Journal :: struct {
	coming, leaving:       Half,
	half_max:              int,
	batch_end, batch_size: int, // of the one that is on its way, 0 when none is
	lost:                  int,
}

// What an earlier service left is there again. A problem means that nothing is kept, and only counted. `folder` is made when
// it is missing, and only this person can read it.
journal_open :: proc(folder: string, bytes_max: int) -> (j: ^Journal, problem: string) {
	j = new(Journal)
	j.half_max = max(bytes_max / 2, 1_024)
	j.coming.path, j.leaving.path = strings.concatenate({folder, "events"}), strings.concatenate({folder, "events.leaving"})
	if !private_folder(folder) do return j, strings.concatenate({"Ice’s service can’t write to ", folder, "."}, context.temp_allocator)
	half_open(&j.coming)
	half_open(&j.leaving)
	return
}

journal_close :: proc(j: ^Journal) {
	delete(j.coming.path)
	delete(j.leaving.path)
	free(j)
}

// Copies them. False when some of them couldn't be written: they are counted as lost.
journal_add :: proc(j: ^Journal, events: []Event) -> bool {
	lost := j.lost
	bytes := make([dynamic]u8, context.temp_allocator)
	n := 0
	for event in events {
		start := len(bytes)
		resize(&bytes, start + 8)
		wire_put(&bytes, event)
		size := len(bytes) - start - 8
		// One that takes a quarter of a file would push out thousands of others.
		if size > j.half_max / 4 { resize(&bytes, start); j.lost += 1; continue }
		endian.unchecked_put_u32le(bytes[start:], u32(size))
		endian.unchecked_put_u32le(bytes[start + 4:], hash.crc32(bytes[start + 8:]))
		n += 1
		if len(bytes) >= j.half_max / 4 { append_all(j, bytes[:], n); clear(&bytes); n = 0 }
	}
	append_all(j, bytes[:], n)
	return j.lost == lost
}

@(private = "file")
append_all :: proc(j: ^Journal, bytes: []u8, n: int) {
	if n == 0 do return
	if j.coming.size > 0 && j.coming.size + len(bytes) > j.half_max {
		j.lost += j.leaving.count
		turn(j)
	}
	c := &j.coming
	if c.size == 0 {
		os.remove(c.path)
		head: [HEAD]u8
		copy(head[:], MAGIC)
		c.base, c.at = flow_id_new(), HEAD
		endian.unchecked_put_u64le(head[8:], c.base)
		endian.unchecked_put_u64le(head[16:], HEAD)
		if !private_append(c.path, head[:]) { j.lost += n; os.remove(c.path); return }
		c.size = HEAD
	}
	if private_append(c.path, bytes) {
		c.size += len(bytes)
		c.count += n
		return
	}
	// A part of it may be there, and nothing after that could be read.
	j.lost += n
	if !file_cut(c.path, c.size) do half_drop(c)
}

// The oldest events that the window doesn't have. The same ones come again until they are done. The caller owns the batch,
// see `wire_free`. False when there are none.
journal_next :: proc(j: ^Journal, events_max: int) -> (batch: Batch, ok: bool) {
	for {
		l := &j.leaving
		if l.size == 0 {
			if j.coming.count == 0 do return
			turn(j)
			if l.size == 0 do return // the file couldn't be renamed
		}
		file, err := os.open(l.path)
		if err != nil { j.lost += l.count; half_drop(l); continue }
		events := make([dynamic]Event)
		at, seen := l.at, 0
		most := j.batch_end > 0 ? j.batch_size : max(events_max, 1)
		for seen < most && at - l.at < JOURNAL_BATCH_BYTES {
			bytes := next_event(file, &at, l.size) or_break
			seen += 1
			if event, is_good := wire_take(Event, bytes); is_good do append(&events, event)
			else do j.lost += 1
		}
		os.close(file)
		if len(events) > 0 {
			j.batch_end, j.batch_size = at, seen
			shrink(&events)
			return {l.base + u64(l.at), events[:]}, true
		}
		delete(events)
		if seen > 0 { take_along(l, at, seen); continue }
		half_drop(l)
	}
}

// The window has these.
journal_done :: proc(j: ^Journal, number: u64) {
	l := &j.leaving
	if j.batch_end == 0 || number != l.base + u64(l.at) do return // it was too long ago, and they have gone
	take_along(l, j.batch_end, j.batch_size)
	j.batch_end, j.batch_size = 0, 0
}

// What waits now is gone. Not what was counted.
journal_forget :: proc(j: ^Journal) {
	half_drop(&j.coming)
	half_drop(&j.leaving)
	j.batch_end, j.batch_size = 0, 0
}

journal_count :: proc(j: ^Journal) -> int { return j.coming.count + j.leaving.count }

// How many events had to go since the journal was opened, because there was no room for them.
journal_lost :: proc(j: ^Journal) -> int { return j.lost }

// What came in is handed over from now on. The caller has counted what is left in the other one.
@(private = "file")
turn :: proc(j: ^Journal) {
	l, c := &j.leaving, &j.coming
	half_drop(l)
	j.batch_end, j.batch_size = 0, 0
	if os.rename(c.path, l.path) != nil { j.lost += c.count; half_drop(c); return }
	l.size, l.at, l.base, l.count = c.size, c.at, c.base, c.count
	c.size, c.count = 0, 0
}

@(private = "file")
half_drop :: proc(h: ^Half) {
	os.remove(h.path)
	h.size, h.at, h.count = 0, 0, 0
}

@(private = "file")
take_along :: proc(h: ^Half, to, n: int) {
	h.at = to
	h.count = max(0, h.count - n)
	if h.at >= h.size { half_drop(h); return }
	file, err := os.open(h.path, {.Write})
	if err != nil do return // at worst they come once more, with the same number
	bytes: [8]u8
	endian.unchecked_put_u64le(bytes[:], u64(to))
	os.write_at(file, bytes[:], 16)
	os.close(file)
}

@(private = "file")
next_event :: proc(file: ^os.File, at: ^int, size: int) -> (bytes: []u8, ok: bool) {
	head: [8]u8
	if at^ + 8 > size || !read_all(file, head[:], at^) do return
	length := int(endian.unchecked_get_u32le(head[:]))
	if length > size - at^ - 8 do return
	bytes = make([]u8, length, context.temp_allocator)
	if !read_all(file, bytes, at^ + 8) || hash.crc32(bytes) != endian.unchecked_get_u32le(head[4:]) do return
	at^ += 8 + length
	return bytes, true
}

@(private = "file")
read_all :: proc(file: ^os.File, bytes: []u8, at: int) -> bool {
	n, _ := os.read_at(file, bytes, i64(at))
	return n == len(bytes)
}

// Finds out what is in it. Everything from the first event on that isn't whole is cut off, so that new ones can follow.
@(private = "file")
half_open :: proc(h: ^Half) {
	bytes, err := os.read_entire_file(h.path, context.allocator)
	if err != nil do return
	defer delete(bytes)
	private_close(h.path)
	if len(bytes) < HEAD || string(bytes[:8]) != MAGIC { half_drop(h); return }
	h.base = endian.unchecked_get_u64le(bytes[8:])
	from := endian.unchecked_get_u64le(bytes[16:])
	h.at, h.size = HEAD, HEAD
	for h.size + 8 <= len(bytes) {
		length := int(endian.unchecked_get_u32le(bytes[h.size:]))
		if length > len(bytes) - h.size - 8 || hash.crc32(bytes[h.size + 8:][:length]) != endian.unchecked_get_u32le(bytes[h.size + 4:]) do break
		if u64(h.size) >= from do h.count += 1
		else do h.at = h.size + 8 + length
		h.size += 8 + length
	}
	if h.count == 0 do half_drop(h)
	else if h.size < len(bytes) && !file_cut(h.path, h.size) do half_drop(h)
}
