package ice

import "base:runtime"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

// What Ice remembers across restarts, as the window has it. The database itself is in `database.odin`.
//
// Writing happens on a thread of its own, which has the only connection that may change anything. The main thread makes
// plain bytes of what changed and hands them over, so a slow disk never holds up a frame. It reads with a connection that
// can't change anything. Everything here that takes a `Record` belongs to the main thread.

RECORD_FILE :: "ice.sqlite"
RECORD_EVERY :: 20 // seconds. Writing for each connection would keep a disk awake, and no more than this is lost in a crash
RECORD_CLOSE_WAIT :: 1500 * time.Millisecond

// What was said, in bytes: so much is worth a write of its own, so much of it stays in memory, and so much may wait for a disk
// that takes nothing any more.
SAID_WAITING :: 32 << 20
SAID_IN_MEMORY :: 32 << 20
SAID_UNWRITTEN :: 64 << 20

Record :: struct {
	folder:      string, // owned
	path:        string, // of the database, "" when no connection is kept
	saved_at:    f64, // on the frame's clock
	filled:      u64, // the connection that the reader has open, so what was said on it stays
	problem:     string, // why nothing is kept, in words for the reader, "" when all is well
	writer:      ^Writer,
	reading:     ^Database,
}

@(private = "file")
Write_Rows :: struct { rows: []Database_Row, weight: int }
@(private = "file")
Write_Setting :: struct { name: string, value: []u8 } // no value: it goes
@(private = "file")
Write_Preferences :: struct { bytes: []u8 }
@(private = "file")
Write_Baselines :: struct { list: []Baseline, at: Moment }
@(private = "file")
Write_Forget :: struct {}
@(private = "file")
Write :: union { Write_Rows, Write_Setting, Write_Preferences, Write_Baselines, Write_Forget }

@(private = "file")
Writer :: struct {
	allocator:  runtime.Allocator,
	thread:     ^thread.Thread,
	wakes:      sync.Sema,
	is_gone:    sync.Sema,
	mutex:      sync.Mutex, // for these four
	given:      [dynamic]Write,
	kept_since: Moment,
	problem:    string,
	is_busy:    bool, // something was taken and isn't written yet

	is_over:    bool, // atomic, like the next one
	needs_all:  bool, // the file was damaged. What is in memory goes into the new one

	db:         ^Database, // from here on it is all the thread's own
	folder:     string,
	held:       [dynamic]Write, // in order. What couldn't be written stays, and goes along with the next one
	rows:       int, // written since somebody tidied up
	weight:     int,
}

// ── Opening and closing ──

// Reads what is there into the store, and makes a record where there is none. `next_id`: above every number in it.
record_open :: proc(folder: string, s: ^Store, next_id: ^u64) -> (r: Record) {
	private_folder(folder)
	r.folder = strings.clone(folder)
	next_id^ = flow_id_new()
	path := strings.concatenate({folder, RECORD_FILE}, context.temp_allocator)
	db, err, problem := database_open(path)
	if err == .Damaged do db, err, problem = database_start_over(path)
	if err != .None {
		r.problem = strings.clone(problem)
		return
	}
	r.path = strings.clone(path)

	now := now_moment()
	flows, _ := database_flows(db, {from = now - FLOWS_AGE_MAX, to = now + 60, limit = FLOWS_MAX}, allocator = s.allocator)
	#reverse for f in flows {
		// Whatever became of it, it isn't open any more. What the service saw may be, and it says so (sight.odin).
		if f.state == .Active && !f.is_served {
			f.state, f.ended = .Closed, f.last_moved
			store_restore(s, f)
			store_note(s, f)
		} else {
			store_restore(s, f)
		}
	}
	delete(flows)
	record_import(db, folder, s, now)
	next_id^ = max(next_id^, u64(database_whole(db, "SELECT ifnull(max(id), 0) FROM flows;")))

	w := new(Writer)
	w.allocator, w.db, w.folder, w.kept_since = context.allocator, db, strings.clone(folder), database_kept_since(db)
	w.thread = thread.create_and_start_with_poly_data(w, writer_run)
	r.writer = w
	return
}

// The record of an earlier Ice, once. It is only removed when all of it is in the new one.
@(private = "file")
record_import :: proc(db: ^Database, folder: string, s: ^Store, now: Moment) {
	path := strings.concatenate({folder, "connections"}, context.temp_allocator)
	bytes, err := os.read_entire_file(path, context.allocator)
	if err != nil do return
	defer delete(bytes)
	flows := make([dynamic]^Flow, context.temp_allocator)
	{
		context.allocator = s.allocator
		record_old_read(bytes, &flows)
	}
	slice.sort_by(flows[:], proc(a, b: ^Flow) -> bool { return a.started < b.started })
	rows := make([dynamic]Database_Row, 0, len(flows), context.temp_allocator)
	last: u64
	was_paused := s.is_paused
	s.is_paused = false
	for f in flows {
		// A clock that was wrong once must not leave something from next year at the top.
		if f.ended > now + 60 || now - f.ended > FLOWS_AGE_MAX { flow_discard(f); continue }
		last = max(last + 1, u64(f.started * 1e6))
		f.id = last
		store_apply(s, f)
		if kept := store_flow(s, last); kept != nil do append(&rows, database_row(kept))
	}
	s.is_paused = was_paused
	if database_save(db, rows[:]) do os.remove(path)
	database_take_error(db)
	for row in rows do database_row_free(row)
}

// Writes what is still waiting, also the connections that are still open, as far as Ice saw them. Nothing else runs in the
// meantime, so it has a limit: false when the disk took longer. The thread is left to itself then, and what it hasn't written
// is lost.
record_close :: proc(r: ^Record, s: ^Store, is_served := false) -> (is_whole: bool) {
	is_whole = true
	if w := r.writer; w != nil {
		now := now_moment()
		// The service goes on watching its own, and tells the next window how they ended.
		for f in s.flows do if f.state == .Active && !(f.is_served && is_served) {
			f.state, f.ended = .Closed, max(f.started, now)
			store_note(s, f)
		}
		record_save(r, s, 0)
		sync.atomic_store(&w.is_over, true)
		sync.sema_post(&w.wakes)
		is_whole = sync.sema_wait_with_timeout(&w.is_gone, RECORD_CLOSE_WAIT)
		if is_whole {
			thread.join(w.thread)
			thread.destroy(w.thread)
			for one in w.given do write_free(one)
			delete(w.given)
			delete(w.problem)
			delete(w.folder)
			free(w)
		}
	}
	database_close(r.reading)
	delete(r.problem)
	delete(r.path)
	delete(r.folder)
	r^ = {}
	return
}

// Everything in the folder, so that nothing is left to read. Only while no Ice has it open.
record_erase :: proc(folder: string) {
	names := [?]string{RECORD_FILE, RECORD_FILE + "-wal", RECORD_FILE + "-shm", RECORD_FILE + ".damaged", RECORD_FILE + ".damaged-wal", RECORD_FILE + ".damaged-shm", PREFERENCES_FILE, "connections", "settings"}
	for name in names do os.remove(strings.concatenate({folder, name}, context.temp_allocator))
}

// ── Saving ──

// Seconds until something has to be written, on the clock that `record_save` gets. -1: nothing waits.
record_due :: proc(r: ^Record, s: ^Store, now: f64) -> f64 {
	if r.writer == nil do return len(s.unsaved) > 0 || s.said_unsaved > 0 ? 0 : -1
	if len(s.unsaved) == 0 do return -1
	return s.said_unsaved > SAID_WAITING ? 0 : max(0, r.saved_at + RECORD_EVERY - now)
}

// Hands over everything that changed since the last time.
record_save :: proc(r: ^Record, s: ^Store, now: f64) {
	r.saved_at = now
	w := r.writer
	if w != nil && sync.atomic_exchange(&w.needs_all, false) do for f in s.flows {
		for &x in f.exchanges do x.is_unsaved = true
		for &c in f.chunks do c.is_unsaved = true
		store_note(s, f, {.Row, .Words})
	}
	is_idle := true
	if w != nil {
		sync.guard(&w.mutex)
		is_idle = !w.is_busy && len(w.given) == 0
	}
	// Only what was written may go, and that is known of everything before this. With a disk that takes nothing it has to go
	// all the same, some time.
	record_lighten(r, s, is_idle ? SAID_IN_MEMORY : SAID_IN_MEMORY + SAID_UNWRITTEN)
	if w != nil && len(s.unsaved) > 0 {
		rows := make([]Database_Row, len(s.unsaved))
		weight := 0
		for f, i in s.unsaved {
			rows[i] = database_row(f, false, .Words in f.unsaved)
			weight += len(rows[i].flow)
			for item in rows[i].items do weight += len(item.bytes)
		}
		give(w, Write_Rows{rows, weight})
	}
	for f in s.unsaved {
		f.unsaved = {}
		for &x in f.exchanges do x.is_unsaved = false
		for &c in f.chunks do c.is_unsaved = false
	}
	clear(&s.unsaved)
	s.said_unsaved = 0
}

flow_said_bytes :: proc(f: ^Flow) -> (n: int) {
	for x in f.exchanges do n += 1_024 + len(x.request_body) + len(x.answer_body) + 512 * len(x.frames)
	for c in f.chunks do n += 128 + len(c.bytes)
	return
}

// What was said leaves the memory once it is written and over, the oldest first. The record has it, see `record_fill`.
@(private = "file")
record_lighten :: proc(r: ^Record, s: ^Store, room: int) {
	context.allocator = s.allocator
	room := room
	#reverse for f in s.flows {
		if len(f.exchanges) + len(f.chunks) == 0 do continue
		room -= flow_said_bytes(f)
		if room >= 0 || f.state == .Active || f.unsaved != {} || f.id == r.filled do continue
		wire_free(&f.exchanges)
		wire_free(&f.chunks)
		f.is_abridged = r.writer != nil
	}
}

// Gets back what was said on a connection, before it is shown. It stays until another one is opened. False when it isn't
// in the record any more, or can't be read.
record_fill :: proc(r: ^Record, s: ^Store, f: ^Flow) -> bool {
	r.filled = f.id
	if !f.is_abridged do return true
	db := record_reading(r)
	if db == nil do return false
	exchanges, chunks := database_contents(db, f.id, s.allocator)
	if err, _ := database_take_error(db); err != .None {
		wire_free(&exchanges, s.allocator)
		wire_free(&chunks, s.allocator)
		return false
	}
	// An answer that came after the rest had left the memory is newer than what the record has.
	for x in f.exchanges {
		is_known := false
		for &old in exchanges do if old.id == x.id { wire_free(&old, s.allocator); old, is_known = x, true; break }
		if !is_known do append(&exchanges, x)
	}
	for c in f.chunks do append(&chunks, c)
	delete(f.exchanges)
	delete(f.chunks)
	f.exchanges, f.chunks, f.is_abridged = exchanges, chunks, false
	return true
}

// To ask the record something from the main thread, see `database_ask.odin`. Nil when there is none. It sees what was
// written, which can be `RECORD_EVERY` seconds behind.
record_reading :: proc(r: ^Record) -> ^Database {
	if r.reading == nil && r.path != "" do r.reading, _, _ = database_open(r.path, true)
	return r.reading
}

// From when on every connection is still here. 0 when none had to go yet.
record_kept_since :: proc(r: ^Record) -> Moment {
	if r.writer == nil do return 0
	sync.guard(&r.writer.mutex)
	return r.writer.kept_since
}

// Why nothing is written right now, "" when all is well. Lives until the end of the frame.
record_problem :: proc(r: ^Record) -> string {
	if r.writer == nil do return r.problem
	sync.guard(&r.writer.mutex)
	return strings.clone(r.writer.problem, context.temp_allocator)
}

// Every connection and every total. What the reader decided stays. The store is emptied with `store_forget`.
record_forget_flows :: proc(r: ^Record) { if r.writer != nil do give(r.writer, Write_Forget{}) }

// "Clear every recorded connection".
record_forget :: proc(e: ^Explorer) {
	store_forget(e.store)
	record_forget_flows(&app.record)
}

// ── What the reader decided ──

SERVICE_MISSING :: "service_missing"
READING_STOPPED :: "reading_stopped"
RUNNING_SINCE :: "running_since"
@(private = "file")
MARK :: "mark:"

// These have a file of their own next to the record: a damaged record must not turn a blocking Ice into one that only
// watches, and neither must a Linux without SQLite.
PREFERENCES_FILE :: "preferences"

// The caller owns them, see `wire_free`. False when there are none yet, or they can't be read.
preferences_read :: proc(folder: string) -> (Preferences, bool) {
	bytes, err := os.read_entire_file(strings.concatenate({folder, PREFERENCES_FILE}, context.temp_allocator), context.temp_allocator)
	if err != nil do return {}, false
	return wire_take(Preferences, bytes)
}

// Copies them.
preferences_write :: proc(folder: string, p: ^Preferences) {
	bytes := make([dynamic]u8)
	wire_put(&bytes, p^)
	shrink(&bytes)
	if w := app.record.writer; w != nil && app.record.folder == folder { give(w, Write_Preferences{bytes[:]}); return }
	// Without a record there is no thread that writes, and this is one small file.
	file_replace(strings.concatenate({folder, PREFERENCES_FILE}, context.temp_allocator), bytes[:])
	delete(bytes)
}

// For whoever asks from Terminal: whether Ice misses connections because its service isn't there, and whether nothing is
// read although the switch is on.
record_set_state :: proc(r: ^Record, service_missing, reading_stopped: bool) {
	record_set(r, SERVICE_MISSING, service_missing)
	record_set(r, READING_STOPPED, reading_stopped)
}

record_set_snapshot :: proc(r: ^Record, snapshot: Snapshot) { record_set(r, strings.concatenate({MARK, snapshot.name}, context.temp_allocator), snapshot) }
record_remove_snapshot :: proc(r: ^Record, name: string) { if r.writer != nil do give(r.writer, Write_Setting{strings.concatenate({MARK, name}), nil}) }

@(private = "file")
record_set :: proc(r: ^Record, name: string, value: $T) {
	if r.writer == nil do return
	bytes := make([dynamic]u8)
	wire_put(&bytes, value)
	shrink(&bytes)
	give(r.writer, Write_Setting{strings.clone(name), bytes[:]})
}

// The newest first. They live in the temporary allocator.
database_snapshots :: proc(db: ^Database) -> []Snapshot {
	list := make([dynamic]Snapshot, context.temp_allocator)
	answer := database_ask(db, "SELECT value FROM settings WHERE name >= 'mark:' AND name < 'mark;';", nil)
	for database_next(&answer) do append(&list, wire_take(Snapshot, sqlite_bytes(answer.row, 0), context.temp_allocator) or_continue)
	slice.sort_by(list[:], proc(a, b: Snapshot) -> bool { return a.at > b.at })
	return list[:]
}

// What is known as normal: which programs go where. In the temporary allocator.
record_baselines :: proc(r: ^Record) -> []Baseline {
	db := record_reading(r)
	return db != nil ? database_baselines(db, context.temp_allocator) : nil
}

// Copies them. The ones that are known already stay as they are.
record_add_baselines :: proc(r: ^Record, list: []Baseline) {
	if r.writer == nil || len(list) == 0 do return
	copied := make([]Baseline, len(list))
	for b, i in list do copied[i] = {strings.clone(b.app), strings.clone(b.site)}
	give(r.writer, Write_Baselines{copied, now_moment()})
}

// ── The thread that writes ──

@(private = "file")
give :: proc(w: ^Writer, one: Write) {
	{
		sync.guard(&w.mutex)
		append(&w.given, one)
	}
	sync.sema_post(&w.wakes)
}

@(private = "file")
write_free :: proc(one: Write) {
	switch o in one {
	case Write_Rows:
		for row in o.rows do database_row_free(row)
		delete(o.rows)
	case Write_Setting: delete(o.name); delete(o.value)
	case Write_Preferences: delete(o.bytes)
	case Write_Baselines:
		for b in o.list { delete(b.app); delete(b.site) }
		delete(o.list)
	case Write_Forget:
	}
}

@(private = "file")
writer_run :: proc(w: ^Writer) {
	context.allocator = w.allocator
	database_put(w.db, RUNNING_SINCE, now_moment())
	database_take_error(w.db)
	for is_over := false; !is_over; {
		sync.sema_wait(&w.wakes)
		is_over = sync.atomic_load(&w.is_over)
		{
			sync.guard(&w.mutex)
			append(&w.held, ..w.given[:])
			clear(&w.given)
			w.is_busy = len(w.held) > 0
		}
		write_held(w)
		if w.db != nil && (w.rows >= 1_500 || w.weight > 256 << 20) {
			database_tidy(w.db, now_moment())
			database_take_error(w.db)
			w.rows, w.weight = 0, 0
		}
		kept_since := w.db != nil ? database_kept_since(w.db) : 0
		sync.guard(&w.mutex)
		w.is_busy, w.kept_since = len(w.held) > 0, kept_since
		free_all(context.temp_allocator)
	}
	if w.db != nil do sqlite_checkpoint(w.db.handle, true)
	database_close(w.db)
	for one in w.held do write_free(one)
	delete(w.held)
	sync.sema_post(&w.is_gone)
}

// Everything in order, up to the first that can't be written. The preferences are in a file of their own, so nothing holds
// them up.
@(private = "file")
write_held :: proc(w: ^Writer) {
	kept := 0
	is_stuck := false
	for one in w.held {
		_, is_preferences := one.(Write_Preferences)
		if is_stuck && !is_preferences { w.held[kept] = one; kept += 1; continue }
		err, problem := write(w, one)
		if err == .Damaged {
			database_close(w.db)
			path := strings.concatenate({w.folder, RECORD_FILE}, context.temp_allocator)
			w.db, err, problem = database_start_over(path)
			if err == .None {
				sync.atomic_store(&w.needs_all, true)
				err, problem = write(w, one)
			}
		}
		if !is_stuck do tell_problem(w, problem)
		if err == .None { write_free(one); continue }
		is_stuck = true
		w.held[kept] = one
		kept += 1
	}
	resize(&w.held, kept)
	lose_oldest(w)
}

@(private = "file")
write :: proc(w: ^Writer, one: Write) -> (err: Database_Error, problem: string) {
	if o, is_preferences := one.(Write_Preferences); is_preferences {
		if !file_replace(strings.concatenate({w.folder, PREFERENCES_FILE}, context.temp_allocator), o.bytes) do return .Failed, "Ice can’t write its settings."
		return
	}
	if w.db == nil do return .Failed, "The record is damaged, and there can’t be a new one."
	#partial switch o in one {
	case Write_Rows:
		if database_save(w.db, o.rows) { w.rows += len(o.rows); w.weight += o.weight }
	case Write_Setting:
		if o.value == nil do database_whole(w.db, "DELETE FROM settings WHERE name = ?1;", o.name)
		else do database_set(w.db, o.name, o.value)
	case Write_Baselines: database_add_baselines(w.db, o.list, o.at)
	case Write_Forget: database_forget_flows(w.db)
	}
	return database_take_error(w.db)
}

@(private = "file")
tell_problem :: proc(w: ^Writer, problem: string) {
	sync.guard(&w.mutex)
	if w.problem == problem do return
	delete(w.problem)
	w.problem = strings.clone(problem)
}

// Only a full disk gets this far, and that mustn't take the memory with it. First what was said goes, then the oldest
// connections themselves.
@(private = "file")
lose_oldest :: proc(w: ^Writer) {
	weight, rows := 0, 0
	#reverse for &one in w.held {
		o := (&one.(Write_Rows)) or_continue
		weight += o.weight
		if weight > SAID_UNWRITTEN do for &row in o.rows {
			for item in row.items { o.weight -= len(item.bytes); weight -= len(item.bytes); delete(item.bytes) }
			delete(row.items)
			row.items = nil
		}
		rows += len(o.rows)
		if rows <= FLOWS_MAX do continue
		for row in o.rows do database_row_free(row)
		delete(o.rows)
		o^ = {}
	}
}

// ── Settings ──

Settings :: struct { width, height: int }

settings_read :: proc(folder: string, s: ^Store) -> (to: Settings) {
	path := strings.concatenate({folder, "settings"}, context.temp_allocator)
	bytes, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil do return
	rest := string(bytes)
	for line in strings.split_lines_iterator(&rest) {
		at := strings.index_byte(line, '=')
		if at < 0 do continue
		name, value := line[:at], line[at + 1:]
		switch name {
		case "width": to.width, _ = strconv.parse_int(value, 10)
		case "height": to.height, _ = strconv.parse_int(value, 10)
		case "fine": // what the reader said is fine
			bar := strings.index_byte(value, '|')
			if bar < 0 do continue
			for flag in Flag do if flag_code(flag) == value[:bar] do store_mute(s, flag, value[bar + 1:], true)
		}
	}
	return
}

settings_write :: proc(folder: string, s: ^Store, settings: Settings) {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "width=")
	strings.write_int(&b, settings.width)
	strings.write_string(&b, "\nheight=")
	strings.write_int(&b, settings.height)
	strings.write_byte(&b, '\n')
	for key, is_muted in s.muted do if is_muted && !strings.contains_rune(key, '\n') {
		strings.write_string(&b, "fine=")
		strings.write_string(&b, key)
		strings.write_byte(&b, '\n')
	}
	file_replace(strings.concatenate({folder, "settings"}, context.temp_allocator), transmute([]u8)strings.to_string(b))
}
