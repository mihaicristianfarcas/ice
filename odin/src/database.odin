package ice

import "core:math"
import "core:os"
import "core:strings"

// The record: connections, what was said on them, their totals by the hour for 90 days, and what the reader decided.
//
// A connection is one small row, written again as it goes on. What was said on it is written once, next to it, and only read
// when somebody opens that connection. Everything happens in batches, all of one or nothing of it, and the file only ever
// belongs to the person who made it. A database is used by one thread at a time; each thread that asks opens its own.

DATABASE_VERSION :: 1
DATABASE_FLOWS_MAX :: 25_000
DATABASE_BYTES_MAX :: 2 << 30
DATABASE_DAYS :: 90 // for the totals
LOOKUP_AGE :: 3_600
FLAGGED_AGE :: 7 * 86_400
LOOKUP_REACH :: 60 // seconds. Answers are used again for about a minute

Database_Error :: enum u8 { None, No_Library, Missing, Cant_Open, Failed, Damaged, Older, Newer }

@(private = "file")
Prepared :: enum u8 { Save, Counted, Set_Counted, Add_Total, Take_Total, Keep_Exchange, Keep_Chunk, Items, First_Items, Set_Kind, Index, Lookups, Get, Set, Baseline }

Database :: struct {
	handle:           Sqlite_Db,
	path:             string,
	err:              Database_Error, // the first since somebody looked, see `database_take_error`
	detail:           string, // what SQLite says about it, owned
	is_reading:       bool,
	has_index:        bool, // FTS5. Without it a search reads through all of them
	prepared:         [Prepared]Sqlite_Row,
	programs, places: map[string]i64, // row numbers, so that writing the same ones again doesn't mean looking them up
}

// One connection as it goes into the record. It is plain bytes, so it can be made on one thread and written by another.
Database_Row :: struct {
	flow:          []u8, // as `wire.odin` writes it, without what was said
	items:         []Database_Item, // what was said, as far as it isn't in the record yet
	is_searchable: bool, // it is new, or something that a search looks at has changed
}
Database_Item :: struct { id: u64, bytes: []u8 } // an Exchange, or with id 0 a Chunk

// What a row is. Most lookups lead nowhere anyone will ask about, so they are kept for less time.
Row_Kind :: enum u8 {
	Connection,
	Lookup,
	Kept_Lookup, // it led to a connection that is kept, or was blocked
	Flagged, // worth a look, or the lookup that led to one that is. Stays for a week, however much came after it
}

LOOKUPS_SITE :: Site_Party{"lookups", "Name lookups"}

// A name lookup is the first step of some other connection, not something to list by itself.
flow_site :: proc(f: ^Flow) -> Site_Party { return flow_is_lookup(f) ? LOOKUPS_SITE : site_of(f) }
flow_place :: proc(f: ^Flow) -> string { return f.question != nil && f.question.name != "" ? f.question.name : flow_destination(f) }
program_app_key :: proc(p: ^Program) -> string { return p.bundle_id != "" ? p.bundle_id : p.path != "" ? p.path : app_of(p).id }

@(private = "file")
row_kind :: proc(f: ^Flow) -> Row_Kind {
	for flag in f.flags do if is_worth_a_look(flag, f) do return .Flagged
	if !flow_is_lookup(f) do return .Connection
	return f.state == .Blocked ? .Kept_Lookup : .Lookup
}

hour_of :: proc(m: Moment) -> i64 { return i64(math.floor(m / 3_600)) * 3_600 }

// Everything in it is new, see `database_row_free`. `all` also takes what was written before.
database_row :: proc(f: ^Flow, all := true, is_searchable := true) -> (row: Database_Row) {
	light := f^
	light.exchanges, light.chunks = {}, {}
	light.is_abridged = false
	bytes := make([dynamic]u8, 0, 512)
	wire_put(&bytes, light)
	items := make([dynamic]Database_Item)
	for x in f.exchanges do if all || x.is_unsaved {
		item := make([dynamic]u8)
		wire_put(&item, x)
		append(&items, Database_Item{max(x.id, 1), item[:]})
	}
	for c in f.chunks do if all || c.is_unsaved {
		item := make([dynamic]u8)
		wire_put(&item, c)
		append(&items, Database_Item{0, item[:]})
	}
	shrink(&bytes)
	shrink(&items)
	return {bytes[:], items[:], is_searchable}
}

database_row_free :: proc(row: Database_Row) {
	delete(row.flow)
	for item in row.items do delete(item.bytes)
	delete(row.items)
}

// ── Opening ──

@(private = "file")
SCHEMA :: `
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -2000;
PRAGMA mmap_size = 16777216;
PRAGMA wal_autocheckpoint = 1000;
PRAGMA journal_size_limit = 16777216;
CREATE TABLE IF NOT EXISTS flows (
	id INTEGER PRIMARY KEY, started REAL NOT NULL, last REAL NOT NULL, kind INTEGER NOT NULL DEFAULT 0,
	program INTEGER NOT NULL DEFAULT 0, place INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0,
	bytes_in INTEGER NOT NULL DEFAULT 0, is_blocked INTEGER NOT NULL DEFAULT 0, payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS flows_started ON flows(started);
CREATE INDEX IF NOT EXISTS flows_kind ON flows(kind, started);
CREATE TABLE IF NOT EXISTS contents (
	flow INTEGER NOT NULL, item INTEGER NOT NULL, place INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (flow, item)
);
CREATE TABLE IF NOT EXISTS programs (
	id INTEGER PRIMARY KEY, app_key TEXT NOT NULL, app_id TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL, is_system INTEGER NOT NULL,
	UNIQUE (app_id, app_key)
);
CREATE TABLE IF NOT EXISTS places (
	id INTEGER PRIMARY KEY, destination TEXT NOT NULL, site_id TEXT NOT NULL, site_name TEXT NOT NULL, country TEXT NOT NULL,
	UNIQUE (destination, site_id)
);
CREATE TABLE IF NOT EXISTS hourly_totals (
	hour INTEGER NOT NULL, program INTEGER NOT NULL, place INTEGER NOT NULL, bytes_out INTEGER NOT NULL, bytes_in INTEGER NOT NULL,
	connections INTEGER NOT NULL, blocked INTEGER NOT NULL, PRIMARY KEY (hour, program, place)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS baselines (app TEXT NOT NULL, site TEXT NOT NULL, first_at REAL NOT NULL, PRIMARY KEY (app, site)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
`

@(private = "file")
INDEX :: "CREATE VIRTUAL TABLE IF NOT EXISTS words USING fts5(app, destination, address, details, tokenize = 'unicode61');"
@(private = "file")
PLAIN_INDEX :: "CREATE TABLE IF NOT EXISTS plain_words (rowid INTEGER PRIMARY KEY, words TEXT NOT NULL);"

@(private = "file", rodata)
STATEMENTS := [Prepared]string {
	.Save = `INSERT INTO flows (id, started, last, kind, payload) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (id) DO UPDATE SET
		started = excluded.started, last = excluded.last, kind = max(kind, excluded.kind), payload = excluded.payload;`,
	.Counted = "SELECT program, place, bytes_out, bytes_in, is_blocked FROM flows WHERE id = ?1;",
	.Set_Counted = "UPDATE flows SET program = ?2, place = ?3, bytes_out = ?4, bytes_in = ?5, is_blocked = ?6 WHERE id = ?1;",
	.Add_Total = `INSERT INTO hourly_totals (hour, program, place, bytes_out, bytes_in, connections, blocked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
		ON CONFLICT (hour, program, place) DO UPDATE SET bytes_out = bytes_out + excluded.bytes_out, bytes_in = bytes_in + excluded.bytes_in,
		connections = connections + excluded.connections, blocked = blocked + excluded.blocked;`,
	.Take_Total = `UPDATE hourly_totals SET bytes_out = max(0, bytes_out - ?4), bytes_in = max(0, bytes_in - ?5),
		connections = max(0, connections - ?6), blocked = max(0, blocked - ?7) WHERE hour = ?1 AND program = ?2 AND place = ?3;`,
	// A request keeps its place when its answer comes. A piece of a conversation has no number of its own, so its place is one.
	.Keep_Exchange = `INSERT INTO contents (flow, item, place, payload) VALUES (?1, ?2, (SELECT ifnull(max(place) + 1, 0) FROM contents WHERE flow = ?1), ?3)
		ON CONFLICT (flow, item) DO UPDATE SET payload = excluded.payload;`,
	.Keep_Chunk = `INSERT INTO contents (flow, item, place, payload)
		SELECT ?1, -1 - ifnull(max(place) + 1, 0), ifnull(max(place) + 1, 0), ?2 FROM contents WHERE flow = ?1;`,
	.Items = "SELECT item, payload FROM contents WHERE flow = ?1 ORDER BY place;",
	.First_Items = "SELECT payload FROM contents WHERE flow = ?1 AND item > 0 ORDER BY place LIMIT 3;",
	.Set_Kind = "UPDATE flows SET kind = max(kind, ?1) WHERE id = ?2;",
	.Index = "INSERT OR REPLACE INTO words (rowid, app, destination, address, details) VALUES (?1, ?2, ?3, ?4, ?5);",
	.Lookups = `SELECT f.payload FROM flows f JOIN places l ON l.id = f.place
		WHERE f.started >= ?1 AND f.started <= ?2 AND l.site_id = 'lookups' AND lower(l.destination) = ?3 LIMIT 50;`,
	.Get = "SELECT value FROM settings WHERE name = ?1;",
	.Set = "INSERT INTO settings (name, value) VALUES (?1, ?2) ON CONFLICT (name) DO UPDATE SET value = excluded.value;",
	.Baseline = "INSERT OR IGNORE INTO baselines (app, site, first_at) VALUES (?1, ?2, ?3);",
}

@(private = "file")
PLAIN_STATEMENT :: "INSERT OR REPLACE INTO plain_words (rowid, words) VALUES (?1, ?2 || char(10) || ?3 || char(10) || ?4 || char(10) || ?5);"

// Opens the record, or makes one. With `is_reading` nothing in it can be changed, and none is made where there is none.
// `problem` is in words for the reader, and lives until the end of the frame. `plainly`: as if there were no FTS5.
database_open :: proc(path: string, is_reading := false, plainly := false) -> (db: ^Database, err: Database_Error, problem: string) {
	if !sqlite_is_there() do return nil, .No_Library, SQLITE_ABSENT
	if is_reading && !os.exists(path) do return nil, .Missing, strings.concatenate({"Ice has no record at ", path, ". Open Ice once, so that it starts one."}, context.temp_allocator)
	db = new(Database)
	db.path, db.is_reading = strings.clone(path), is_reading
	if is_reading do open_to_read(db)
	else do open_to_write(db)
	if db.err == .None {
		db.has_index = !plainly && has_words(db, "words", INDEX)
		if !db.has_index && !has_words(db, "plain_words", PLAIN_INDEX) do database_note(db)
	}
	if db.err == .None do for sql, which in STATEMENTS {
		text := which == .Index && !db.has_index ? PLAIN_STATEMENT : sql
		db.prepared[which] = sqlite_prepare(db.handle, text)
		if db.prepared[which] == nil { database_note(db); break }
	}
	if db.err == .None && !is_reading do index_all(db)
	if db.err == .None do return db, .None, ""
	err, problem = database_take_error(db)
	database_close(db)
	return nil, err, problem
}

database_close :: proc(db: ^Database) {
	if db == nil do return
	for row in db.prepared do sqlite_finish(row)
	sqlite_close(db.handle)
	names_forget(db)
	delete(db.programs)
	delete(db.places)
	delete(db.path)
	delete(db.detail)
	free(db)
}

@(private = "file")
open_to_write :: proc(db: ^Database) {
	// SQLite gives the files next to it the same permissions, so this one has to be there first, and closed to others.
	private_close(db.path)
	if !os.exists(db.path) {
		if file, err := os.open(db.path, {.Write, .Create, .Excl}, PRIVATE); err == nil do os.close(file)
	}
	for end in ([?]string{"-wal", "-shm"}) do private_close(strings.concatenate({db.path, end}, context.temp_allocator))
	ok: bool
	if db.handle, ok = sqlite_open(db.path, SQLITE_READ_WRITE | SQLITE_CREATE); !ok { database_note(db, .Cant_Open); return }
	// A damaged file opens all the same. Reading its first page is what tells.
	version := database_whole(db, "PRAGMA user_version;")
	if database_whole(db, "SELECT count(*) FROM sqlite_master;"); db.err != .None do return
	if version > DATABASE_VERSION { db.err = .Newer; return }
	if !sqlite_do(db.handle, SCHEMA) { database_note(db); return }
	if version < DATABASE_VERSION && !sqlite_do(db.handle, "PRAGMA user_version = 1;") do database_note(db)
}

@(private = "file")
open_to_read :: proc(db: ^Database) {
	attempt :: proc(db: ^Database, name: string, flags: i32) {
		ok: bool
		if db.handle, ok = sqlite_open(name, flags | SQLITE_READ_ONLY); !ok { database_note(db, .Cant_Open); return }
		if !sqlite_do(db.handle, "PRAGMA temp_store = MEMORY; SELECT count(*) FROM sqlite_master;") do database_note(db)
	}
	attempt(db, db.path, 0)
	if db.err != .None && db.err != .Damaged && file_length(strings.concatenate({db.path, "-wal"}, context.temp_allocator)) == 0 {
		// SQLite wants to put a file next to it, and a sandbox may not let it. While Ice is closed, everything is in this one.
		sqlite_close(db.handle)
		db.handle, db.err = nil, .None
		attempt(db, database_uri(db.path), SQLITE_URI)
	}
	if db.err != .None do return
	version := database_whole(db, "PRAGMA user_version;")
	if version != DATABASE_VERSION do db.err = version > DATABASE_VERSION ? .Newer : .Older
}

@(private = "file")
database_uri :: proc(path: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, len(path) > 0 && path[0] == '/' ? "file://" : "file:///")
	digits := "0123456789ABCDEF"
	for c in transmute([]u8)path {
		switch c {
		case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '/', '-', '_', '.', ':': strings.write_byte(&b, c)
		case '\\': strings.write_byte(&b, '/')
		case:
			strings.write_byte(&b, '%')
			strings.write_byte(&b, digits[c >> 4])
			strings.write_byte(&b, digits[c & 15])
		}
	}
	strings.write_string(&b, "?immutable=1")
	return strings.to_string(b)
}

// Whether there is this kind of index. Asking it something is what tells whether SQLite can still read it.
@(private = "file")
has_words :: proc(db: ^Database, table, making: string) -> bool {
	if !db.is_reading && !sqlite_do(db.handle, making) do return false
	row := sqlite_prepare(db.handle, strings.concatenate({"SELECT rowid FROM ", table, " LIMIT 1;"}, context.temp_allocator))
	sqlite_finish(row)
	return row != nil
}

database_note :: proc(db: ^Database, err := Database_Error.Failed) {
	if db.err != .None do return
	db.err = sqlite_is_damaged(db.handle) ? .Damaged : err
	delete(db.detail)
	db.detail = strings.clone(sqlite_message(db.handle))
}

// What went wrong since the last time, in words that live until the end of the frame.
database_take_error :: proc(db: ^Database) -> (err: Database_Error, problem: string) {
	err = db.err
	db.err = .None
	say :: proc(parts: ..string) -> string { return strings.concatenate(parts, context.temp_allocator) }
	switch err {
	case .None:
	case .No_Library: problem = SQLITE_ABSENT
	case .Missing: problem = say("Ice has no record at ", db.path, ". Open Ice once, so that it starts one.")
	case .Cant_Open: problem = say("Ice can’t open its record: ", db.detail)
	case .Failed: problem = say("Ice can’t use its record: ", db.detail)
	case .Damaged: problem = say("The record is damaged: ", db.detail)
	case .Older: problem = "This record is from an older Ice. Open Ice once, so that it brings it up to date."
	case .Newer: problem = "This record is from a newer Ice. Use the one that came with it."
	}
	return
}

database_whole :: proc(db: ^Database, sql: string, values: ..Sqlite_Value) -> (n: i64) {
	row := sqlite_prepare(db.handle, sql)
	defer sqlite_finish(row)
	if row == nil { database_note(db); return }
	sqlite_bind(row, values)
	switch sqlite_step(row) {
	case .Row: return sqlite_whole(row, 0)
	case .Done:
	case .Failed: database_note(db)
	}
	return
}

@(private = "file")
run :: proc(db: ^Database, which: Prepared, values: ..Sqlite_Value) -> bool {
	row := db.prepared[which]
	sqlite_bind(row, values)
	ok := sqlite_step(row) == .Done
	if !ok do database_note(db)
	sqlite_reset(row)
	return ok
}

@(private = "file")
run_text :: proc(db: ^Database, sql: string, values: ..Sqlite_Value) {
	row := sqlite_prepare(db.handle, sql)
	defer sqlite_finish(row)
	if row == nil { database_note(db); return }
	sqlite_bind(row, values)
	for {
		switch sqlite_step(row) {
		case .Row: continue
		case .Done: return
		case .Failed: database_note(db); return
		}
	}
}

// Goes through the rows of an answer. An answer that broke off is noted: half of one would look like a whole one.
Database_Answer :: struct { db: ^Database, row: Sqlite_Row }

database_ask :: proc(db: ^Database, sql: string, values: []Sqlite_Value) -> (a: Database_Answer) {
	a = {db, sqlite_prepare(db.handle, sql)}
	if a.row == nil do database_note(db)
	else do sqlite_bind(a.row, values)
	return
}

database_next :: proc(a: ^Database_Answer) -> bool {
	if a.row == nil do return false
	step := sqlite_step(a.row)
	if step == .Row do return true
	if step == .Failed do database_note(a.db)
	sqlite_finish(a.row)
	a.row = nil
	return false
}

// For whoever doesn't want the rest.
database_enough :: proc(a: ^Database_Answer) { sqlite_finish(a.row); a.row = nil }

// ── Starting over ──

// Puts a damaged file aside, and goes on with a new one that has the settings, as far as they can still be read. Recording
// nothing at all would be worse than losing the last day. Only for Ice itself: somebody else would pull the file out from
// under it. Nobody may have it open.
database_start_over :: proc(path: string, plainly := false) -> (db: ^Database, err: Database_Error, problem: string) {
	aside := strings.concatenate({path, ".damaged"}, context.temp_allocator)
	for end in ([?]string{"", "-wal", "-shm"}) {
		to := strings.concatenate({aside, end}, context.temp_allocator)
		os.remove(to)
		os.rename(strings.concatenate({path, end}, context.temp_allocator), to)
	}
	db, err, problem = database_open(path, plainly = plainly)
	if err != .None do return
	old, is_open := sqlite_open(aside, SQLITE_READ_WRITE)
	defer sqlite_close(old)
	if !is_open do return
	if row := sqlite_prepare(old, "SELECT name, value FROM settings;"); row != nil {
		// When the connections went, this no longer says anything.
		for sqlite_step(row) == .Row do if name := sqlite_text(row, 0); name != KEPT_SINCE do run(db, .Set, name, sqlite_bytes(row, 1))
		sqlite_finish(row)
	}
	if row := sqlite_prepare(old, "SELECT app, site, first_at FROM baselines;"); row != nil {
		for sqlite_step(row) == .Row do run(db, .Baseline, sqlite_text(row, 0), sqlite_text(row, 1), sqlite_real(row, 2))
		sqlite_finish(row)
	}
	err, problem = database_take_error(db)
	return
}

// ── Writing ──

// Writes connections, all of them or none. What moved since they were last written goes into the totals of the hours.
database_save :: proc(db: ^Database, rows: []Database_Row) -> bool {
	if len(rows) == 0 do return true
	if !sqlite_do(db.handle, "BEGIN IMMEDIATE;") { database_note(db); return false }
	for row in rows {
		save(db, row)
		if db.err != .None do break
	}
	// After all of them, because a lookup may be written after the connection that it led to.
	if db.err == .None do for row in rows do if row.is_searchable {
		f := flow_from(row.flow) or_continue
		kind := row_kind(f)
		if lookup := database_lookup(db, f); lookup != nil do run(db, .Set_Kind, i64(kind == .Flagged ? Row_Kind.Flagged : Row_Kind.Kept_Lookup), i64(lookup.id))
		if db.err != .None do break
	}
	if db.err == .None && !sqlite_do(db.handle, "COMMIT;") do database_note(db)
	if db.err == .None do return true
	sqlite_do(db.handle, "ROLLBACK;")
	names_forget(db) // some of them may have been taken back with it
	return false
}

// Everything lives until the end of the frame. Who an address belongs to comes from the table, which is newer than the record.
@(private = "file")
flow_from :: proc(bytes: []u8, allocator := context.temp_allocator) -> (f: ^Flow, ok: bool) {
	value := wire_take(Flow, bytes, allocator) or_return
	f = new_clone(value, allocator)
	// Whatever somebody wrote into the file, nothing later meets a connection that can't be.
	is_sane := f.program != nil && f.started > 0 && f.started < 1e11 && f.last_moved >= f.started && f.last_moved < 1e11 && (f.ended == 0 || f.ended >= f.started && f.ended < 1e11)
	for s in f.activity.samples do is_sane &&= s.offset >= 0 && s.offset < 1e10
	if len(f.activity.samples) > SAMPLES_MAX + 1 || !(f.activity.step >= 0) || f.activity.step == 0 && len(f.activity.samples) > 0 do is_sane = false
	if !is_sane { wire_free(f, allocator); free(f, allocator); return nil, false }
	f.owner = owner_of(f.remote)
	return f, true
}

@(private = "file")
save :: proc(db: ^Database, row: Database_Row) {
	f, ok := flow_from(row.flow)
	if !ok || f.id == 0 || f.id > u64(max(i64)) do return
	id := i64(f.id)
	before, is_known := counted_before(db, id)
	if !run(db, .Save, id, f.started, f.last_moved, i64(row_kind(f)), row.flow) do return
	for item in row.items {
		// Whoever wrote it lets go of it afterwards, so a full disk has to be heard of.
		if item.id != 0 do run(db, .Keep_Exchange, id, i64(item.id & u64(max(i64))), item.bytes)
		else do run(db, .Keep_Chunk, id, item.bytes)
		if db.err != .None do return
	}
	count(db, f, before, is_known)
	if row.is_searchable do index(db, f)
}

@(private = "file")
index :: proc(db: ^Database, f: ^Flow) {
	details := make([dynamic]string, context.temp_allocator)
	append(&details, f.program.bundle_id, f.program.acting.name, f.owner.organization, f.owner.country, f.program.command, f.blocked_by)
	if f.is_read {
		row := db.prepared[.First_Items]
		sqlite_bind(row, {i64(f.id)})
		for sqlite_step(row) == .Row {
			x := wire_take(Exchange, sqlite_bytes(row, 0), context.temp_allocator) or_continue
			append(&details, x.method, x.path)
		}
		sqlite_reset(row)
	}
	texts := [4]string{app_of(f.program).name, flow_place(f), address_text(f.remote), strings.join(details[:], " ", context.temp_allocator)}
	if !db.has_index do for &text in texts do text = strings.to_lower(text, context.temp_allocator)
	run(db, .Index, i64(f.id), texts[0], texts[1], texts[2], texts[3])
}

// An index that doesn't have every connection was made by an Ice on another SQLite, and is made again.
@(private = "file")
index_all :: proc(db: ^Database) {
	table := db.has_index ? "words" : "plain_words"
	if database_whole(db, "SELECT count(*) FROM flows;") == database_whole(db, strings.concatenate({"SELECT count(*) FROM ", table, ";"}, context.temp_allocator)) do return
	if !sqlite_do(db.handle, strings.concatenate({"BEGIN IMMEDIATE; DELETE FROM ", table, ";"}, context.temp_allocator)) { database_note(db); return }
	answer := database_ask(db, "SELECT id, payload FROM flows;", nil)
	for database_next(&answer) {
		if f, ok := flow_from(sqlite_bytes(answer.row, 1)); ok do index(db, f)
		else do run(db, .Index, sqlite_whole(answer.row, 0), "", "", "", "") // so that this doesn't come again at every start
	}
	if !sqlite_do(db.handle, "COMMIT;") { database_note(db); sqlite_do(db.handle, "ROLLBACK;") }
}

// The lookup that led to a connection. It is a connection of its own, and usually another program makes it on the app's
// behalf. So the match is by name and time, and an answer that contains the address settles it.
database_lookup :: proc(db: ^Database, f: ^Flow) -> (best: ^Flow) {
	if flow_is_lookup(f) || f.is_inbound || f.host == "" do return
	row := db.prepared[.Lookups]
	name := strings.trim_suffix(strings.to_lower(f.host, context.temp_allocator), ".")
	sqlite_bind(row, {f.started - LOOKUP_REACH, f.started + 1, name})
	defer sqlite_reset(row)
	most := math.NEG_INF_F64
	for sqlite_step(row) == .Row {
		lookup := flow_from(sqlite_bytes(row, 0)) or_continue
		score := -abs(f.started - lookup.started)
		if lookup.question != nil {
			address := address_text(f.remote)
			if len(lookup.question.answers) > 0 do score += 200
			for a in lookup.question.answers do if a.value == address { score += 1_000; break }
		}
		if program_app_key(lookup.program) == program_app_key(f.program) do score += 100
		if score > most do best, most = lookup, score
	}
	return
}

// ── Totals by the hour ──

@(private = "file")
Counted :: struct { program, place: i64, out, inn: u64, is_blocked: bool }

@(private = "file")
counted_before :: proc(db: ^Database, id: i64) -> (c: Counted, is_known: bool) {
	row := db.prepared[.Counted]
	sqlite_bind(row, {id})
	defer sqlite_reset(row)
	if sqlite_step(row) != .Row do return
	return {sqlite_whole(row, 0), sqlite_whole(row, 1), u64(max(0, sqlite_whole(row, 2))), u64(max(0, sqlite_whole(row, 3))), sqlite_whole(row, 4) != 0}, true
}

@(private = "file")
clamped :: proc(n: u64) -> i64 { return i64(min(n, u64(max(i64)))) }

// Adds what is new about a connection to the hours it happened in. When its app or its place got a better name in the
// meantime, what was counted under the old one moves over.
@(private = "file")
count :: proc(db: ^Database, f: ^Flow, before: Counted, is_known: bool) {
	now := Counted{program_row(db, f.program), place_row(db, f), f.out, f.inn, flow_is_blocked(f)}
	if is_known && now == before || db.err != .None do return
	known, is_known := before, is_known
	if is_known && (before.program != now.program || before.place != now.place) {
		count_hours(db, f, before, {}, false, false)
		known, is_known = {}, false
	}
	count_hours(db, f, now, known, is_known, true)
	run(db, .Set_Counted, i64(f.id), now.program, now.place, clamped(now.out), clamped(now.inn), i64(now.is_blocked))
}

@(private = "file")
Hour :: struct { hour: i64, out, inn: u64 }

@(private = "file")
count_hours :: proc(db: ^Database, f: ^Flow, now, before: Counted, is_known, is_adding: bool) {
	hours := make([dynamic]Hour, context.temp_allocator)
	start := hour_of(f.started)
	is_new, is_newly_blocked := !is_known, now.is_blocked && !(is_known && before.is_blocked)
	if is_new || is_newly_blocked do append(&hours, Hour{hour = start})
	hours_of(f, {min(before.out, now.out), now.out}, {min(before.inn, now.inn), now.inn}, &hours)
	for h in hours {
		is_first := h.hour == start
		run(db, is_adding ? .Add_Total : .Take_Total, h.hour, now.program, now.place, clamped(h.out), clamped(h.inn), i64(is_new && is_first), i64(is_newly_blocked && is_first))
	}
}

// The hours in which a stretch of a connection's bytes moved. The stretch is counted from its first byte.
@(private = "file")
hours_of :: proc(f: ^Flow, out, inn: [2]u64, hours: ^[dynamic]Hour) {
	add :: proc(hours: ^[dynamic]Hour, hour: i64, out, inn: u64) {
		if out == 0 && inn == 0 do return
		for &h in hours do if h.hour == hour { h.out += out; h.inn += inn; return }
		append(hours, Hour{hour, out, inn})
	}
	overlap :: proc(a, b: [2]u64) -> u64 { from, to := max(a[0], b[0]), min(a[1], b[1]); return to > from ? to - from : 0 }
	last := hour_of(f.last_moved)
	if len(f.activity.samples) == 0 || hour_of(f.started) == last { add(hours, last, out[1] - out[0], inn[1] - inn[0]); return }
	sent, got: u64
	for s in f.activity.samples {
		to_sent, to_got := sent + min(s.out, max(u64) - sent), got + min(s.inn, max(u64) - got)
		add(hours, min(last, hour_of(f.started + f64(s.offset))), overlap(out, {sent, to_sent}), overlap(inn, {got, to_got}))
		sent, got = to_sent, to_got
	}
	// Whatever the samples don't explain, up to the end.
	add(hours, last, overlap(out, {sent, max(sent, out[1])}), overlap(inn, {got, max(got, inn[1])}))
}

@(private = "file")
names_forget :: proc(db: ^Database) {
	for name in db.programs do delete(name)
	for name in db.places do delete(name)
	clear(&db.programs)
	clear(&db.places)
}

@(private = "file")
program_row :: proc(db: ^Database, p: ^Program) -> i64 {
	app, key := app_of(p), program_app_key(p)
	return named_row(db, &db.programs, app.id, key,
		"INSERT INTO programs (app_id, app_key, name, path, is_system) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (app_id, app_key) DO UPDATE SET name = excluded.name;",
		"SELECT id FROM programs WHERE app_id = ?1 AND app_key = ?2;", {app.id, key, app.name, p.path, i64(app.is_system)})
}

@(private = "file")
place_row :: proc(db: ^Database, f: ^Flow) -> i64 {
	site, destination := flow_site(f), flow_place(f)
	return named_row(db, &db.places, destination, site.id,
		"INSERT INTO places (destination, site_id, site_name, country) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (destination, site_id) DO UPDATE SET site_name = excluded.site_name;",
		"SELECT id FROM places WHERE destination = ?1 AND site_id = ?2;", {destination, site.id, site.name, f.owner.country})
}

@(private = "file")
named_row :: proc(db: ^Database, known: ^map[string]i64, one, other, making, finding: string, values: []Sqlite_Value) -> i64 {
	name := strings.concatenate({one, "\x00", other}, context.temp_allocator)
	if id, ok := known[name]; ok do return id
	// Enough for a few hours of new ones. The database has the rest.
	if len(known) > 4_000 do names_forget(db)
	run_text(db, making, ..values)
	id := database_whole(db, finding, one, other)
	if db.err == .None do known[strings.clone(name)] = id
	return id
}

// ── What the reader decided, by name ──

KEPT_SINCE :: "kept_since"

database_set :: proc(db: ^Database, name: string, value: []u8) -> bool { return run(db, .Set, name, value) }

database_get :: proc(db: ^Database, name: string, allocator := context.temp_allocator) -> (value: []u8, ok: bool) {
	row := db.prepared[.Get]
	sqlite_bind(row, {name})
	defer sqlite_reset(row)
	if sqlite_step(row) != .Row do return
	bytes := sqlite_bytes(row, 0)
	value = make([]u8, len(bytes), allocator)
	copy(value, bytes)
	return value, true
}

database_put :: proc(db: ^Database, name: string, value: $T) -> bool {
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, value)
	return database_set(db, name, bytes[:])
}

// The caller owns what comes back, see `wire_free`.
database_take :: proc($T: typeid, db: ^Database, name: string, allocator := context.allocator) -> (value: T, ok: bool) {
	return wire_take(T, database_get(db, name) or_return, allocator)
}

// From when on every connection is still here. 0 when none had to go yet.
database_kept_since :: proc(db: ^Database) -> Moment {
	at, _ := database_take(Moment, db, KEPT_SINCE)
	return at
}

// The first time that a program reached a site.
Baseline :: struct { app, site: string }

database_baselines :: proc(db: ^Database, allocator := context.allocator) -> []Baseline {
	list := make([dynamic]Baseline, allocator)
	answer := database_ask(db, "SELECT app, site FROM baselines;", nil)
	for database_next(&answer) do append(&list, Baseline{strings.clone(sqlite_text(answer.row, 0), allocator), strings.clone(sqlite_text(answer.row, 1), allocator)})
	return list[:]
}

database_add_baselines :: proc(db: ^Database, list: []Baseline, at: Moment) -> bool {
	if !sqlite_do(db.handle, "BEGIN IMMEDIATE;") { database_note(db); return false }
	for b in list do if !run(db, .Baseline, b.app, strings.to_lower(b.site, context.temp_allocator), at) do break
	if db.err == .None && !sqlite_do(db.handle, "COMMIT;") do database_note(db)
	if db.err != .None do sqlite_do(db.handle, "ROLLBACK;")
	return db.err == .None
}

// ── Keeping within limits ──

// Keeps the latest connections with the lookups that led to them. Lookups that led nowhere are forgotten sooner: they are
// about half of all rows, and nothing leads to them later. What is worth a look stays for a week. A connection that is still
// talking is never removed, or it would be counted twice.
//
// What was said can take far more room than the connections do. Fewer of them are kept when all of it is over `bytes_max`.
database_prune :: proc(db: ^Database, now: Moment, flows_max := DATABASE_FLOWS_MAX, bytes_max := i64(DATABASE_BYTES_MAX)) {
	remove(db, "kind = 1 AND started < ?1 AND last < ?1", now - LOOKUP_AGE)
	last: Moment
	answer := database_ask(db, "SELECT started FROM flows WHERE kind = 0 ORDER BY started DESC LIMIT 1 OFFSET ?1;", {i64(flows_max)})
	for database_next(&answer) do last = sqlite_real(answer.row, 0)
	last = max(last, first_without_room(db, bytes_max))
	if last > 0 {
		// Never back in time: a connection that stayed because it was still talking may be the oldest one here.
		oldest := max(last, database_kept_since(db))
		remove(db, "started <= ?1 AND last <= ?1 AND kind != 3", oldest)
		remove(db, "last <= ?1", min(oldest, now - FLAGGED_AGE))
		database_put(db, KEPT_SINCE, oldest)
	}
	// Some free pages are always needed again. After a lot has gone, the file gets smaller step by step.
	spare := database_whole(db, "PRAGMA freelist_count;") - database_whole(db, "PRAGMA page_count;") / 10
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "PRAGMA incremental_vacuum(")
	strings.write_i64(&b, clamp(spare, 200, 5_000))
	strings.write_string(&b, ");")
	run_text(db, strings.to_string(b))
}

// When the newest connection began that has no room any more. Some more than needed go, so that this isn't due again at once.
@(private = "file")
first_without_room :: proc(db: ^Database, bytes_max: i64) -> Moment {
	pages := database_whole(db, "PRAGMA page_count;") - database_whole(db, "PRAGMA freelist_count;")
	if pages * database_whole(db, "PRAGMA page_size;") <= bytes_max do return 0
	left := bytes_max / 10 * 9
	// The length of a blob is known without reading it.
	answer := database_ask(db, "SELECT started, 1024 + ifnull((SELECT sum(length(payload)) FROM contents WHERE flow = flows.id), 0) FROM flows ORDER BY started DESC;", nil)
	defer database_enough(&answer)
	for database_next(&answer) {
		left -= sqlite_whole(answer.row, 1)
		if left < 0 do return sqlite_real(answer.row, 0)
	}
	return 0
}

// Connections, what a search knows of them, and what was said on them.
@(private = "file")
remove :: proc(db: ^Database, condition: string, at: Moment) {
	for start in ([?]string{db.has_index ? "DELETE FROM words WHERE rowid IN (SELECT id" : "DELETE FROM plain_words WHERE rowid IN (SELECT id", "DELETE FROM contents WHERE flow IN (SELECT id", "DELETE"}) {
		is_last := start == "DELETE"
		run_text(db, strings.concatenate({start, " FROM flows WHERE ", condition, is_last ? ";" : ");"}, context.temp_allocator), at)
		if db.err != .None do return
	}
}

database_prune_totals :: proc(db: ^Database, now: Moment, days := DATABASE_DAYS) {
	run_text(db, "DELETE FROM hourly_totals WHERE hour < ?1;", hour_of(now - f64(days) * 86_400))
	if db.err != .None || sqlite_changes(db.handle) == 0 do return
	run_text(db, "DELETE FROM programs WHERE id NOT IN (SELECT program FROM hourly_totals) AND id NOT IN (SELECT program FROM flows);")
	run_text(db, "DELETE FROM places WHERE id NOT IN (SELECT place FROM hourly_totals) AND id NOT IN (SELECT place FROM flows);")
	names_forget(db)
}

// Now and then, after a lot was written.
database_tidy :: proc(db: ^Database, now: Moment) {
	database_prune(db, now)
	database_prune_totals(db, now)
	if db.has_index do sqlite_do(db.handle, "INSERT INTO words(words) VALUES('optimize');")
	sqlite_checkpoint(db.handle, false)
}

// Every connection, and the totals with them. What the reader decided stays, and so does what is known as normal.
database_forget_flows :: proc(db: ^Database) -> bool {
	table := db.has_index ? "DELETE FROM words;" : "DELETE FROM plain_words;"
	ok := sqlite_do(db.handle, strings.concatenate({"BEGIN IMMEDIATE; DELETE FROM flows; DELETE FROM contents; DELETE FROM hourly_totals; DELETE FROM programs; DELETE FROM places; DELETE FROM settings WHERE name = '" + KEPT_SINCE + "';", table, "COMMIT;"}, context.temp_allocator))
	if !ok { database_note(db); sqlite_do(db.handle, "ROLLBACK;") }
	names_forget(db)
	return ok
}

// ── Reading what was said ──

// The caller owns the lists, and what is in them.
database_contents :: proc(db: ^Database, id: u64, allocator := context.allocator) -> (exchanges: [dynamic]Exchange, chunks: [dynamic]Chunk) {
	exchanges.allocator, chunks.allocator = allocator, allocator
	row := db.prepared[.Items]
	sqlite_bind(row, {i64(id)})
	for {
		step := sqlite_step(row)
		if step == .Failed do database_note(db)
		if step != .Row do break
		if sqlite_whole(row, 0) > 0 do append(&exchanges, wire_take(Exchange, sqlite_bytes(row, 1), allocator) or_continue)
		else do append(&chunks, wire_take(Chunk, sqlite_bytes(row, 1), allocator) or_continue)
	}
	sqlite_reset(row)
	return
}

// A connection from the record. It is marked as abridged when something was said on it that isn't here.
database_flow :: proc(row: Sqlite_Row, at: i32, allocator := context.temp_allocator) -> (f: ^Flow, ok: bool) {
	return flow_from(sqlite_bytes(row, at), allocator)
}
