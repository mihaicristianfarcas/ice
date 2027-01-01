package ice

import "base:intrinsics"
import "base:runtime"
import "core:dynlib"
import "core:strings"
import "core:sync"

// SQLite, as the system brings it: every macOS and every Windows has it, and nearly every Linux. It is looked for when the
// record is opened, so that an Ice without it still shows what happens now.

SQLITE_NAME :: "libsqlite3.dylib" when ODIN_OS == .Darwin else "winsqlite3.dll" when ODIN_OS == .Windows else "libsqlite3.so.0"
SQLITE_ABSENT :: "Ice can’t find SQLite (" + SQLITE_NAME + ") here, so it remembers nothing after it closes."
SQLITE_OLDEST :: 3_024_000 // the first that adds to a row that is there

Sqlite_Db :: distinct rawptr
Sqlite_Row :: distinct rawptr // a statement, and what it stands on

Sqlite_Value :: union { i64, f64, string, []u8 }

@(private = "file")
OK, CORRUPT, NOTADB, ROW, DONE :: 0, 11, 26, 100, 101

SQLITE_READ_ONLY, SQLITE_READ_WRITE, SQLITE_CREATE, SQLITE_URI, SQLITE_FULL_MUTEX :: 0x1, 0x2, 0x4, 0x40, 0x10000

@(private = "file")
Library :: struct {
	open_v2:            proc "c" (path: cstring, db: ^Sqlite_Db, flags: i32, vfs: cstring) -> i32,
	close:              proc "c" (db: Sqlite_Db) -> i32,
	busy_timeout:       proc "c" (db: Sqlite_Db, milliseconds: i32) -> i32,
	exec:               proc "c" (db: Sqlite_Db, sql: cstring, each: rawptr, data: rawptr, message: ^cstring) -> i32,
	errmsg:             proc "c" (db: Sqlite_Db) -> cstring,
	errcode:            proc "c" (db: Sqlite_Db) -> i32,
	libversion_number:  proc "c" () -> i32,
	changes:            proc "c" (db: Sqlite_Db) -> i32,
	wal_checkpoint_v2:  proc "c" (db: Sqlite_Db, name: cstring, mode: i32, size, moved: ^i32) -> i32,
	prepare_v2:         proc "c" (db: Sqlite_Db, sql: [^]u8, length: i32, row: ^Sqlite_Row, rest: ^[^]u8) -> i32,
	step:               proc "c" (row: Sqlite_Row) -> i32,
	reset:              proc "c" (row: Sqlite_Row) -> i32,
	clear_bindings:     proc "c" (row: Sqlite_Row) -> i32,
	finalize:           proc "c" (row: Sqlite_Row) -> i32,
	bind_null:          proc "c" (row: Sqlite_Row, at: i32) -> i32,
	bind_int64:         proc "c" (row: Sqlite_Row, at: i32, value: i64) -> i32,
	bind_double:        proc "c" (row: Sqlite_Row, at: i32, value: f64) -> i32,
	bind_text:          proc "c" (row: Sqlite_Row, at: i32, value: [^]u8, length: i32, free: rawptr) -> i32,
	bind_blob:          proc "c" (row: Sqlite_Row, at: i32, value: [^]u8, length: i32, free: rawptr) -> i32,
	column_int64:       proc "c" (row: Sqlite_Row, at: i32) -> i64,
	column_double:      proc "c" (row: Sqlite_Row, at: i32) -> f64,
	column_text:        proc "c" (row: Sqlite_Row, at: i32) -> [^]u8,
	column_blob:        proc "c" (row: Sqlite_Row, at: i32) -> [^]u8,
	column_bytes:       proc "c" (row: Sqlite_Row, at: i32) -> i32,
	column_type:        proc "c" (row: Sqlite_Row, at: i32) -> i32,
	handle:             dynlib.Library,
}

@(private = "file")
library: Library
@(private = "file")
once: sync.Once
@(private = "file")
is_there: bool

// From any thread. It stays loaded.
sqlite_is_there :: proc() -> bool {
	sync.once_do(&once, proc() {
		// The table of names is only needed while they are looked up.
		context.allocator = runtime.heap_allocator()
		count, ok := dynlib.initialize_symbols(&library, SQLITE_NAME, "sqlite3_", "handle")
		is_there = ok && count == intrinsics.type_struct_field_count(Library) - 1 && library.libversion_number() >= SQLITE_OLDEST
	})
	return is_there
}

sqlite_open :: proc(name: string, flags: i32) -> (db: Sqlite_Db, ok: bool) {
	code := library.open_v2(strings.clone_to_cstring(name, context.temp_allocator), &db, flags | SQLITE_FULL_MUTEX, nil)
	// Another Ice or an agent may be at it at the same time, and already the first statement waits.
	if db != nil do library.busy_timeout(db, 5_000)
	return db, code == OK && db != nil
}

sqlite_close :: proc(db: Sqlite_Db) { if db != nil do library.close(db) }
sqlite_message :: proc(db: Sqlite_Db) -> string { return db == nil ? "no memory" : strings.clone_from_cstring(library.errmsg(db), context.temp_allocator) }
sqlite_is_damaged :: proc(db: Sqlite_Db) -> bool { return db != nil && (library.errcode(db) & 0xff == CORRUPT || library.errcode(db) & 0xff == NOTADB) }
sqlite_changes :: proc(db: Sqlite_Db) -> int { return int(library.changes(db)) }

// Several statements, without values.
sqlite_do :: proc(db: Sqlite_Db, sql: string) -> bool {
	return library.exec(db, strings.clone_to_cstring(sql, context.temp_allocator), nil, nil, nil) == OK
}

// What was written goes from the file next to the record into the record. With `wholly` the other file is empty then.
sqlite_checkpoint :: proc(db: Sqlite_Db, wholly: bool) { library.wal_checkpoint_v2(db, nil, wholly ? 3 : 0, nil, nil) }

sqlite_prepare :: proc(db: Sqlite_Db, sql: string) -> (row: Sqlite_Row) {
	if library.prepare_v2(db, raw_data(sql), i32(len(sql)), &row, nil) != OK do return nil
	return
}

sqlite_finish :: proc(row: Sqlite_Row) { if row != nil do library.finalize(row) }

// The values are only looked at, so they have to stay until `sqlite_reset`.
sqlite_bind :: proc(row: Sqlite_Row, values: []Sqlite_Value) {
	@(static, rodata) nothing := [1]u8{} // no pointer at all would mean NULL, and not something empty
	for value, i in values {
		at := i32(i + 1)
		switch v in value {
		case i64: library.bind_int64(row, at, v)
		case f64: library.bind_double(row, at, v)
		case string: library.bind_text(row, at, len(v) > 0 ? raw_data(v) : raw_data(nothing[:]), i32(len(v)), nil)
		case []u8: library.bind_blob(row, at, len(v) > 0 ? raw_data(v) : raw_data(nothing[:]), i32(len(v)), nil)
		case: library.bind_null(row, at)
		}
	}
}

Sqlite_Step :: enum u8 { Row, Done, Failed }

sqlite_step :: proc(row: Sqlite_Row) -> Sqlite_Step {
	switch library.step(row) {
	case ROW: return .Row
	case DONE: return .Done
	}
	return .Failed
}

sqlite_reset :: proc(row: Sqlite_Row) {
	library.reset(row)
	library.clear_bindings(row)
}

sqlite_whole :: proc(row: Sqlite_Row, at: i32) -> i64 { return library.column_int64(row, at) }
sqlite_real :: proc(row: Sqlite_Row, at: i32) -> f64 { return library.column_double(row, at) }

// Both belong to SQLite, and are gone with the next step.
sqlite_text :: proc(row: Sqlite_Row, at: i32) -> string {
	p := library.column_text(row, at)
	return p == nil ? "" : string(p[:library.column_bytes(row, at)])
}
sqlite_bytes :: proc(row: Sqlite_Row, at: i32) -> []u8 {
	p := library.column_blob(row, at)
	return p == nil ? nil : p[:library.column_bytes(row, at)]
}
