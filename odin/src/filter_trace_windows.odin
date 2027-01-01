package ice

import "base:runtime"
import "core:strings"
import "core:thread"
import win "core:sys/windows"

// Windows tells an administrator which program looked up which name, and which programs start, through its own event tracing.
//
// The session belongs to Windows and not to this process: when the service is killed, it stays. It costs next to nothing,
// writes no file, and the next service ends it before it begins one of its own. Removing the service ends it, too.

foreign import trace_advapi "system:Advapi32.lib"
foreign import trace_tdh "system:tdh.lib"

@(default_calling_convention = "system", private = "file")
foreign trace_advapi {
	StartTraceW :: proc(session: ^u64, name: cstring16, properties: ^Properties) -> u32 ---
	ControlTraceW :: proc(session: u64, name: cstring16, properties: ^Properties, what: u32) -> u32 ---
	EnableTraceEx2 :: proc(session: u64, provider: ^win.GUID, what: u32, level: u8, any, all: u64, patience: u32, parameters: rawptr) -> u32 ---
	OpenTraceW :: proc(file: ^Log_File) -> u64 ---
	ProcessTrace :: proc(traces: ^u64, count: u32, start, end: rawptr) -> u32 ---
	CloseTrace :: proc(trace: u64) -> u32 ---
}
@(default_calling_convention = "system", private = "file")
foreign trace_tdh {
	TdhGetPropertySize :: proc(event: ^Record, contexts_count: u32, contexts: rawptr, count: u32, what: ^Property, size: ^u32) -> u32 ---
	TdhGetProperty :: proc(event: ^Record, contexts_count: u32, contexts: rawptr, count: u32, what: ^Property, size: u32, bytes: [^]u8) -> u32 ---
}

@(private = "file")
NAME :: "Ice Odin"
@(private = "file")
NAME_ROOM :: 64

@(private = "file")
Properties :: struct {
	size, buffer:                         u32, // the header, up to `flags`
	session:                              u64,
	time:                                 i64,
	guid:                                 win.GUID,
	clock, flags:                         u32,
	buffer_size, buffers_min, buffers_max, file_max, mode, flush: u32,
	enable, age, buffers, free, lost, written, lost_buffers, lost_live: u32,
	thread:                               win.HANDLE,
	file_name_at, name_at:                u32,
	name:                                 [NAME_ROOM]u16,
}
#assert(offset_of(Properties, name) == 120)
@(private = "file")
Log_File :: struct #align (8) {
	file:     cstring16,
	name:     cstring16,
	_:        [12]u8,
	mode:     u32,
	_:        [392]u8,
	callback: proc "system" (record: ^Record),
	_:        [8]u8,
	data:     rawptr,
}
#assert(offset_of(Log_File, mode) == 28 && offset_of(Log_File, callback) == 424 && offset_of(Log_File, data) == 440 && size_of(Log_File) == 448)
@(private = "file")
Record :: struct {
	size, type, flags, property: u16,
	thread, pid:                 u32,
	time:                        i64,
	provider:                    win.GUID,
	id:                          u16,
	version, channel, level, op: u8,
	task:                        u16,
	keyword:                     u64,
	kernel_time:                 u64,
	activity:                    win.GUID,
	buffer:                      u32,
	extended_count, length:      u16,
	extended:                    rawptr,
	bytes:                       [^]u8,
	data:                        rawptr,
}
#assert(offset_of(Record, id) == 40 && offset_of(Record, length) == 86 && offset_of(Record, bytes) == 96 && size_of(Record) == 112)
@(private = "file")
Property :: struct { name: cstring16, index, reserved: u32 }

@(private = "file")
LOOKUPS := win.GUID{0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}}
@(private = "file")
PROCESSES := win.GUID{0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}}
@(private = "file")
FINISHED :: 3008
@(private = "file")
STARTED :: 1

// Texts live as long as the call. A thread of the trace's own calls these.
Filter_Trace :: struct {
	session, reading: u64,
	is_quick:         bool,
	thread:           ^thread.Thread,
	data:             rawptr,
	looked_up:        proc(data: rawptr, pid: i32, bytes: []u8, at: Moment), // when it happened, which can be a while ago
	started:          proc(data: rawptr, pid: i32, path: string), // as the kernel writes it
}

@(private = "file")
properties :: proc(is_quick: bool) -> (p: Properties) {
	TRACED, REAL_TIME, IN_MILLISECONDS :: 0x20000, 0x100, 0x10
	p.size, p.flags, p.clock = size_of(Properties), TRACED, 2
	p.buffer_size, p.buffers_min, p.buffers_max = 64, 4, 64
	p.mode, p.flush = REAL_TIME | IN_MILLISECONDS, is_quick ? QUICK : CALM
	p.name_at = u32(offset_of(Properties, name))
	return
}
// Windows hands over events when a buffer is full or this time is over, in milliseconds. A program connects as soon as it
// has an address, so while a rule may be about its name, it has to be heard at once. Otherwise a second is early enough.
@(private = "file")
QUICK, CALM :: 20, 1_000

filter_trace_open :: proc(t: ^Filter_Trace) -> bool {
	ENABLE, INFORMATION, PROCESS :: 1, 4, 0x10
	LIVE, RECORDS :: 0x100, 0x1000_0000
	filter_trace_end_old()
	p := properties(false)
	if code := StartTraceW(&t.session, win.L(NAME), &p); code != 0 { filter_talks("no trace", code); return false }
	EnableTraceEx2(t.session, &PROCESSES, ENABLE, INFORMATION, PROCESS, 0, 0, nil)
	if EnableTraceEx2(t.session, &LOOKUPS, ENABLE, INFORMATION, 0, 0, 0, nil) != 0 { filter_trace_close(t); return false }
	file := Log_File{name = win.L(NAME), mode = LIVE | RECORDS, callback = trace_hears, data = t}
	t.reading = OpenTraceW(&file)
	if t.reading == ~u64(0) { t.reading = 0; filter_trace_close(t); return false }
	t.thread = thread.create_and_start_with_poly_data(t, proc(t: ^Filter_Trace) { ProcessTrace(&t.reading, 1, nil, nil) })
	return true
}

// What is waiting in Windows' buffers comes sooner from here on, or later again.
filter_trace_hurry :: proc(t: ^Filter_Trace, is_quick: bool) {
	UPDATE :: 2
	if t.session == 0 || t.is_quick == is_quick do return
	p := properties(is_quick)
	code := ControlTraceW(t.session, nil, &p, UPDATE)
	filter_talks("hurry", is_quick, code, p.flush, p.mode)
	if code == 0 do t.is_quick = is_quick
}

filter_trace_close :: proc(t: ^Filter_Trace) {
	STOP :: 1
	p := properties(false)
	if t.session != 0 do ControlTraceW(t.session, nil, &p, STOP)
	if t.reading != 0 do CloseTrace(t.reading)
	if t.thread != nil { thread.join(t.thread); thread.destroy(t.thread) }
	t.session, t.reading, t.thread = 0, 0, nil
}

// One that a service left when it was killed.
filter_trace_end_old :: proc() {
	STOP :: 1
	p := properties(false)
	ControlTraceW(0, win.L(NAME), &p, STOP)
}

@(private = "file")
trace_hears :: proc "system" (r: ^Record) {
	if r == nil do return
	t := cast(^Filter_Trace)r.data
	context = runtime.default_context()
	defer free_all(context.temp_allocator)
	if r.provider == LOOKUPS && r.id == FINISHED && r.length > 0 {
		BEFORE_1970 :: 116_444_736_000_000_000 // Windows counts from 1601, in 100 nanoseconds
		t.looked_up(t.data, i32(r.pid), r.bytes[:r.length], f64(r.time - BEFORE_1970) / 1e7)
	} else if r.provider == PROCESSES && r.id == STARTED {
		pid := trace_property(r, win.L("ProcessID"))
		path := trace_property(r, win.L("ImageName"))
		if len(pid) != 4 || len(path) == 0 do return
		t.started(t.data, i32((cast(^u32)raw_data(pid))^), strings.trim_right(text_of_utf16(path), "\x00"))
	}
}

// Where it stands in the event differs between versions of Windows, so Windows looks for it.
@(private = "file")
trace_property :: proc(r: ^Record, name: cstring16) -> []u8 {
	what := Property{name = name, index = max(u32)}
	size: u32
	if TdhGetPropertySize(r, 0, nil, 1, &what, &size) != 0 || size == 0 || size > 64 * 1024 do return nil
	bytes := make([]u8, size, context.temp_allocator)
	if TdhGetProperty(r, 0, nil, 1, &what, size, raw_data(bytes)) != 0 do return nil
	return bytes
}
