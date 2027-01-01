package ice

import "core:fmt"
import "core:strings"

// "Mark this moment": Ice remembers who went where until now, so that later "new" can mean "since then".

MARKS_MAX :: 8 // each is a line in a menu

marks_restore :: proc(e: ^Explorer) {
	db := record_reading(&app.record)
	if db == nil do return
	for m in database_snapshots(db) do if len(e.marks) < MARKS_MAX do append(&e.marks, wire_copy(m))
}

marks_free :: proc(e: ^Explorer) {
	for &m in e.marks do wire_free(&m)
	delete(e.marks)
	delete(e.mark)
}

mark_of :: proc(e: ^Explorer) -> ^Snapshot {
	if e.mark != "" do for &m in e.marks do if m.name == e.mark do return &m
	return nil
}

mark_make :: proc(e: ^Explorer) {
	now := explorer_now(e)
	name := words_mark(now)
	for m in e.marks do if m.name == name { say(e, "This moment is marked already."); return }
	if len(e.marks) >= MARKS_MAX { say(e, fmt.tprintf("There’s room for %d marks. Forget one first.", MARKS_MAX)); return }
	fresh := snapshot_make(name, e.store.flows[:], now)
	record_set_snapshot(&app.record, fresh)
	inject_at(&e.marks, 0, wire_copy(fresh))
	say(e, "Marked. Choose it here later to see what’s new since.", proc(e: ^Explorer) { if len(e.marks) > 0 do mark_forget(e, e.marks[0].name) })
}

mark_forget :: proc(e: ^Explorer, name: string) {
	name := strings.clone(name, context.temp_allocator)
	for &m, i in e.marks do if m.name == name {
		wire_free(&m)
		ordered_remove(&e.marks, i)
		record_remove_snapshot(&app.record, name)
		break
	}
	if e.mark == name do show_span(e, e.span)
	ui.again = true
}

// Everything since a mark, and at first what is new.
show_mark :: proc(e: ^Explorer, name: string) {
	text_set(&e.mark, name)
	field_set(&e.search, "")
	e.is_searching = false
	e.filter = .New
	resort(e)
}

// Which programs had gone to which sites when a moment was marked. In the temporary allocator.
mark_known :: proc(m: ^Snapshot) -> map[string]bool {
	known := make(map[string]bool, context.temp_allocator)
	for pair in m.pairs {
		at := strings.last_index_byte(pair, '|')
		if at < 0 do continue
		place := Flow{host = pair[at + 1:], remote = address_v4(192, 0, 2, 1)}
		// An address counts by itself too, in case its owner had another name at the time.
		if a, is_address := address_parse(place.host); is_address {
			place = {remote = a, owner = owner_of(a)}
			known[strings.concatenate({pair[:at], "|ip:", address_text(a)}, context.temp_allocator)] = true
		}
		known[strings.concatenate({pair[:at], "|", site_of(&place).id}, context.temp_allocator)] = true
	}
	return known
}
