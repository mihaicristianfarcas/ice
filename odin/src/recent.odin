package ice

import "core:slice"

// A map that remembers the entries used last, up to a limit.
//
// Emptying a full one is simpler, but on a busy computer that throws away everything at once, again and again, and each time
// every program has to be looked up from the start. Here the quarter that was used longest ago goes, all in one step, so
// adding an entry stays cheap on average.
Recent :: struct($K, $V: typeid) {
	entries: map[K]Recent_Entry(V),
	limit:   int,
	drops:   proc(key: K, value: V), // for what the key or the value owns. May be nil
	clock:   u64,
}

Recent_Entry :: struct($V: typeid) { value: V, used: u64 }

// Counts as use. The place is good until something is added.
recent_get :: proc(t: ^Recent($K, $V), key: K) -> ^V {
	e, is_known := &t.entries[key]
	if !is_known do return nil
	t.clock += 1
	e.used = t.clock
	return &e.value
}

// The key must not be there yet.
recent_add :: proc(t: ^Recent($K, $V), key: K, value: V) {
	if len(t.entries) >= t.limit do recent_keep(t, t.limit - t.limit / 4 - 1)
	t.clock += 1
	t.entries[key] = {value, t.clock}
}

recent_remove :: proc(t: ^Recent($K, $V), key: K) {
	old_key, old := delete_key(&t.entries, key)
	if old.used != 0 && t.drops != nil do t.drops(old_key, old.value)
}

// Only the ones that were used last stay.
recent_keep :: proc(t: ^Recent($K, $V), count: int) {
	extra := len(t.entries) - max(0, count)
	if extra <= 0 do return
	uses := make([dynamic]u64, 0, len(t.entries), context.temp_allocator)
	for _, e in t.entries do append(&uses, e.used)
	slice.sort(uses[:])
	limit := uses[extra - 1]
	old := make([dynamic]K, 0, extra, context.temp_allocator)
	for key, e in t.entries do if e.used <= limit do append(&old, key)
	for key in old do recent_remove(t, key)
}

recent_free :: proc(t: ^Recent($K, $V)) {
	if t.drops != nil do for key, e in t.entries do t.drops(key, e.value)
	delete(t.entries)
	t.entries = {}
}
