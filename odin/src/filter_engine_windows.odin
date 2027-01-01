package ice

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:strings"
import win "core:sys/windows"

// The Windows Filtering Platform, which every Windows has: filters that Windows checks by itself when a connection opens or
// is accepted, and a word about each one that was refused.
//
// Ice's session is a dynamic one. Its filters belong to this process, and Windows takes them away when it ends, however it
// ends. So nothing stays blocked because Ice has crashed.

foreign import fwpuclnt "system:fwpuclnt.lib"

@(default_calling_convention = "system", private = "file")
foreign fwpuclnt {
	FwpmEngineOpen0 :: proc(server: cstring16, authentication: u32, identity: rawptr, session: ^Session, engine: ^win.HANDLE) -> u32 ---
	FwpmEngineClose0 :: proc(engine: win.HANDLE) -> u32 ---
	FwpmEngineGetOption0 :: proc(engine: win.HANDLE, option: i32, value: ^^Value) -> u32 ---
	FwpmEngineSetOption0 :: proc(engine: win.HANDLE, option: i32, value: ^Value) -> u32 ---
	FwpmProviderAdd0 :: proc(engine: win.HANDLE, provider: ^Provider, descriptor: rawptr) -> u32 ---
	FwpmSubLayerAdd0 :: proc(engine: win.HANDLE, layer: ^Sub_Layer, descriptor: rawptr) -> u32 ---
	FwpmFilterAdd0 :: proc(engine: win.HANDLE, filter: ^Filter, descriptor: rawptr, id: ^u64) -> u32 ---
	FwpmFilterDeleteById0 :: proc(engine: win.HANDLE, id: u64) -> u32 ---
	FwpmTransactionBegin0 :: proc(engine: win.HANDLE, flags: u32) -> u32 ---
	FwpmTransactionCommit0 :: proc(engine: win.HANDLE) -> u32 ---
	FwpmTransactionAbort0 :: proc(engine: win.HANDLE) -> u32 ---
	FwpmGetAppIdFromFileName0 :: proc(path: cstring16, id: ^^Blob) -> u32 ---
	FwpmFreeMemory0 :: proc(memory: ^rawptr) ---
	FwpmNetEventSubscribe1 :: proc(engine: win.HANDLE, subscription: ^Subscription, callback: proc "system" (data: rawptr, event: ^Net_Event), data: rawptr, events: ^win.HANDLE) -> u32 ---
	FwpmNetEventUnsubscribe0 :: proc(engine: win.HANDLE, events: win.HANDLE) -> u32 ---
}

@(private = "file")
Blob :: struct { size: u32, data: [^]u8 }
@(private = "file")
Display :: struct { name, description: cstring16 }
@(private = "file")
Value :: struct {
	type: i32,
	of:   struct #raw_union { small: u32, large: ^u64, blob: ^Blob, bytes16: ^[16]u8, network4: ^Network4, network6: ^Network6 },
}
#assert(size_of(Value) == 16)
@(private = "file")
Network4 :: struct { address, mask: u32 } // in this computer's order of bytes
@(private = "file")
Network6 :: struct { address: [16]u8, bits: u8 }
@(private = "file")
Condition :: struct { field: win.GUID, match: i32, value: Value }
#assert(size_of(Condition) == 40)
@(private = "file")
Session :: struct {
	key:            win.GUID,
	display:        Display,
	flags, patience: u32,
	pid:            u32,
	sid, user:      rawptr,
	is_kernel:      win.BOOL,
}
@(private = "file")
Provider :: struct { key: win.GUID, display: Display, flags: u32, data: Blob, service: cstring16 }
@(private = "file")
Sub_Layer :: struct { key: win.GUID, display: Display, flags: u32, provider: ^win.GUID, data: Blob, weight: u16 }
@(private = "file")
Filter :: struct {
	key:              win.GUID,
	display:          Display,
	flags:            u32,
	provider:         ^win.GUID,
	data:             Blob,
	layer, sub_layer: win.GUID,
	weight:           Value,
	conditions_count: u32,
	conditions:       [^]Condition,
	action:           struct { type: u32, kind: win.GUID },
	raw_context:      [2]u64,
	reserved:         rawptr,
	id:               u64,
	effective_weight: Value,
}
#assert(size_of(Filter) == 200)
@(private = "file")
Subscription :: struct { template: rawptr, flags: u32, session: win.GUID }
@(private = "file")
Net_Event :: struct {
	time:                    win.FILETIME,
	flags:                   u32,
	version:                 i32,
	protocol:                u8,
	_:                       [3]u8,
	local, remote:           [16]u8, // IPv4 as one number
	local_port, remote_port: u16,
	scope:                   u32,
	app:                     Blob,
	user:                    rawptr,
	family:                  i32,
	package_sid:             rawptr,
	type:                    i32,
	of:                      ^Refusal,
}
#assert(offset_of(Net_Event, local) == 20 && offset_of(Net_Event, local_port) == 52 && offset_of(Net_Event, app) == 64 && offset_of(Net_Event, type) == 104 && offset_of(Net_Event, of) == 112)
@(private = "file")
Refusal :: struct { filter: u64, layer: u16, reason, original, current, direction: u32, is_loopback: win.BOOL }

// Made up for Ice, so that `netsh wfp show filters` says whose they are.
@(private = "file")
PROVIDER := win.GUID{0x6b1f0c52, 0x9f0e, 0x4b6a, {0xa4, 0x1d, 0x1c, 0xe0, 0x0d, 0x1e, 0x7a, 0x01}}
@(private = "file")
SUB_LAYER := win.GUID{0x6b1f0c52, 0x9f0e, 0x4b6a, {0xa4, 0x1d, 0x1c, 0xe0, 0x0d, 0x1e, 0x7a, 0x02}}

@(private = "file")
LAYERS := [4]win.GUID { // outgoing over IPv4 and IPv6, then incoming
	{0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}},
	{0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}},
	{0xe1cd9fe7, 0xf4b5, 0x4273, {0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}},
	{0xa3b42c97, 0x9f04, 0x4672, {0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}},
}
@(private = "file")
APP :: win.GUID{0xd78e1e87, 0x8644, 0x4ea5, {0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
@(private = "file")
REMOTE :: win.GUID{0xb235ae9a, 0x1d64, 0x49b8, {0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
@(private = "file")
REMOTE_PORT :: win.GUID{0xc35a604d, 0xd22b, 0x4e1a, {0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
@(private = "file")
LOCAL_PORT :: win.GUID{0x0c1ba1af, 0x5765, 0x453f, {0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
@(private = "file")
PROTOCOL :: win.GUID{0x3971ef2b, 0x623e, 0x4f9a, {0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
@(private = "file")
FLAGS :: win.GUID{0x632ce23b, 0x5167, 0x435c, {0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}

@(private = "file")
Type :: enum i32 { U8 = 1, U16 = 2, U32 = 3, U64 = 4, Bytes16 = 11, Blob = 12, Network4 = 256, Network6 = 257 }
@(private = "file")
ALL_SET, NONE_SET :: 6, 8
@(private = "file")
IS_LOOPBACK, IS_ASKED_AGAIN :: 1, 4

// What Windows refused because of a filter.
Engine_Refusal :: struct {
	filter:                  u64,
	path:                    string, // as the kernel writes it, "" when it didn't say. Lives as long as the call
	local, remote:           Address,
	local_port, remote_port: u16,
	transport:               Transport,
}

Filter_Engine :: struct {
	handle, events: win.HANDLE,
	allocator:      runtime.Allocator,
	filters:        map[Plan_Filter]u64, // what Windows has now, with its number for each. Owns the texts
	was_silent:     bool, // Windows wasn't collecting what it refuses, and Ice asked it to
	told:           proc(data: rawptr, r: Engine_Refusal), // from a thread of Windows'
	told_to:        rawptr,
}

@(private = "file")
engine_problem :: proc(what: string, code: u32) -> string { return fmt.tprintf("Windows didn’t let Ice %s (%x).", what, code) }

filter_engine_open :: proc(e: ^Filter_Engine) -> (problem: string) {
	DYNAMIC, LOCAL, PATIENCE :: 1, 10, 5_000
	e.allocator = context.allocator
	session := Session{display = {win.L("Ice"), nil}, flags = DYNAMIC, patience = PATIENCE}
	if code := FwpmEngineOpen0(nil, LOCAL, nil, &session, &e.handle); code != 0 { e.handle = nil; return engine_problem("filter connections", code) }
	provider := Provider{key = PROVIDER, display = {win.L("Ice"), win.L("Blocks what the reader’s rules say. Gone when Ice’s service is.")}}
	layer := Sub_Layer{key = SUB_LAYER, display = {win.L("Ice"), nil}, provider = &PROVIDER, weight = 0x8000}
	code := FwpmProviderAdd0(e.handle, &provider, nil)
	if code == 0 do code = FwpmSubLayerAdd0(e.handle, &layer, nil)
	// Two programs on one computer, or two of Ice's services: whatever is on this one never leaves it.
	if code == 0 do for i in 0 ..< len(LAYERS) {
		is_loopback := Condition{FLAGS, ALL_SET, {type = i32(Type.U32), of = {small = IS_LOOPBACK}}}
		_, code = engine_add(e, i, ~u64(0), false, mem.slice_ptr(&is_loopback, 1), win.L("Ice: this computer"))
		if code != 0 do break
	}
	if code != 0 { FwpmEngineClose0(e.handle); e.handle = nil; return engine_problem("filter connections", code) }
	return ""
}

// Has Windows say what it refuses. False when it doesn't.
filter_engine_listen :: proc(e: ^Filter_Engine, told: proc(data: rawptr, r: Engine_Refusal), told_to: rawptr) -> bool {
	COLLECT :: 0
	e.told, e.told_to = told, told_to
	value: ^Value
	if FwpmEngineGetOption0(e.handle, COLLECT, &value) == 0 {
		is_on := value.of.small != 0
		FwpmFreeMemory0(cast(^rawptr)&value)
		on := Value{type = i32(Type.U32), of = {small = 1}}
		if !is_on do e.was_silent = FwpmEngineSetOption0(e.handle, COLLECT, &on) == 0
	}
	everything: Subscription
	return FwpmNetEventSubscribe1(e.handle, &everything, engine_hears, e, &e.events) == 0
}

filter_engine_close :: proc(e: ^Filter_Engine) {
	COLLECT :: 0
	if e.handle == nil do return
	// Returns once the last call to `told` has.
	if e.events != nil do FwpmNetEventUnsubscribe0(e.handle, e.events)
	off := Value{type = i32(Type.U32)}
	if e.was_silent do FwpmEngineSetOption0(e.handle, COLLECT, &off)
	FwpmEngineClose0(e.handle)
	for f in e.filters { delete(f.path, e.allocator); delete(f.name, e.allocator) }
	delete(e.filters)
	e^ = {}
}

// Makes Windows' filters the ones that are wanted, all in one step. What stays isn't touched. `gone` hears of each one that is
// taken away, because a word about something it refused can still be on its way.
filter_engine_use :: proc(e: ^Filter_Engine, wanted: []Plan_Filter, gone: proc(data: rawptr, id: u64, f: Plan_Filter), data: rawptr) -> (problem: string) {
	is_wanted := make(map[Plan_Filter]bool, context.temp_allocator)
	for f in wanted do is_wanted[f] = true
	fresh := make([dynamic]Plan_Filter, context.temp_allocator)
	for f in is_wanted do if f not_in e.filters do append(&fresh, f)
	old := make([dynamic]Plan_Filter, context.temp_allocator)
	for f in e.filters do if f not_in is_wanted do append(&old, f)
	if len(fresh) == 0 && len(old) == 0 do return ""

	code := FwpmTransactionBegin0(e.handle, 0)
	if code != 0 do return engine_problem("change its filters", code)
	ids := make([]u64, len(fresh), context.temp_allocator)
	for f in old do if code == 0 do code = FwpmFilterDeleteById0(e.handle, e.filters[f])
	apps := make(map[string]^Blob, context.temp_allocator)
	defer for _, app in apps { app := app; if app != nil do FwpmFreeMemory0(cast(^rawptr)&app) }
	for f, i in fresh {
		if code != 0 do break
		if f.path != "" && f.path not_in apps {
			app: ^Blob
			if FwpmGetAppIdFromFileName0(cstring16(win.utf8_to_wstring(f.path, context.temp_allocator)), &app) != 0 do app = nil
			apps[f.path] = app
		}
		// A program that isn't there can't connect either. When it comes back, its filter is still missing, and is tried again.
		if f.path != "" && apps[f.path] == nil do continue
		ids[i], code = engine_put(e, f, apps[f.path])
	}
	if code == 0 do code = FwpmTransactionCommit0(e.handle)
	else do FwpmTransactionAbort0(e.handle)
	if code != 0 do return engine_problem("change its filters", code)
	for f in old {
		key, id := delete_key(&e.filters, f)
		gone(data, id, key)
		delete(key.path, e.allocator); delete(key.name, e.allocator)
	}
	for f, i in fresh do if ids[i] != 0 {
		kept := f
		kept.path, kept.name = strings.clone(f.path, e.allocator), strings.clone(f.name, e.allocator)
		if e.filters == nil do e.filters = make(map[Plan_Filter]u64, e.allocator)
		e.filters[kept] = ids[i]
	}
	return ""
}

@(private = "file")
engine_put :: proc(e: ^Filter_Engine, f: Plan_Filter, app: ^Blob) -> (id: u64, code: u32) {
	conditions: [8]Condition
	n := 0
	add :: proc(conditions: ^[8]Condition, n: ^int, field: win.GUID, value: Value, match: i32 = 0) { conditions[n^] = {field, match, value}; n^ += 1 }
	network4: Network4
	network6: Network6
	if app != nil do add(&conditions, &n, APP, {type = i32(Type.Blob), of = {blob = app}})
	if f.network.bits > 0 {
		b := f.network.address.bytes
		if f.is_v6 {
			network6 = {b, u8(f.network.bits)}
			add(&conditions, &n, REMOTE, {type = i32(Type.Network6), of = {network6 = &network6}})
		} else {
			network4 = {number4(b), ~u32(0) << uint(32 - f.network.bits)}
			add(&conditions, &n, REMOTE, {type = i32(Type.Network4), of = {network4 = &network4}})
		}
	}
	if f.port != 0 do add(&conditions, &n, REMOTE_PORT, {type = i32(Type.U16), of = {small = u32(f.port)}})
	if f.local_port != 0 do add(&conditions, &n, LOCAL_PORT, {type = i32(Type.U16), of = {small = u32(f.local_port)}})
	// Two of one kind mean either of them.
	if .TCP in f.transports do add(&conditions, &n, PROTOCOL, {type = i32(Type.U8), of = {small = 6}})
	if .UDP in f.transports do add(&conditions, &n, PROTOCOL, {type = i32(Type.U8), of = {small = 17}})
	if f.only_new do add(&conditions, &n, FLAGS, {type = i32(Type.U32), of = {small = IS_ASKED_AGAIN}}, NONE_SET)
	name := strings.concatenate({"Ice: ", f.name != "" ? f.name : fmt.tprint(f.kind)}, context.temp_allocator)
	return engine_add(e, (f.is_inbound ? 2 : 0) + (f.is_v6 ? 1 : 0), u64(1) << 40 - u64(f.step), f.is_block, conditions[:n], cstring16(win.utf8_to_wstring(name, context.temp_allocator)))
}

@(private = "file")
engine_add :: proc(e: ^Filter_Engine, layer: int, weight: u64, is_block: bool, conditions: []Condition, name: cstring16) -> (id: u64, code: u32) {
	BLOCK, PERMIT, FINAL :: 0x1001, 0x1002, 8
	weight := weight
	f := Filter {
		display = {name, nil}, provider = &PROVIDER, layer = LAYERS[layer], sub_layer = SUB_LAYER, weight = {type = i32(Type.U64), of = {large = &weight}},
		conditions_count = u32(len(conditions)), conditions = raw_data(conditions), action = {type = is_block ? BLOCK : PERMIT},
		// Nobody else can turn Ice's no into a yes. Its yes only means that Ice doesn't mind: Windows' own firewall still decides.
		flags = is_block ? FINAL : 0,
	}
	code = FwpmFilterAdd0(e.handle, &f, nil, &id)
	return
}

@(private = "file")
number4 :: proc(b: [16]u8) -> u32 { return u32(b[0]) << 24 | u32(b[1]) << 16 | u32(b[2]) << 8 | u32(b[3]) }

@(private = "file")
engine_hears :: proc "system" (data: rawptr, event: ^Net_Event) {
	CLASSIFY_DROP, HAS_PROTOCOL, HAS_REMOTE, HAS_APP :: 3, 1, 4, 32
	if event == nil || event.type != CLASSIFY_DROP || event.of == nil || event.flags & (HAS_PROTOCOL | HAS_REMOTE) != HAS_PROTOCOL | HAS_REMOTE do return
	if event.protocol != 6 && event.protocol != 17 do return
	e := cast(^Filter_Engine)data
	context = runtime.default_context()
	defer free_all(context.temp_allocator)
	address :: proc(event: ^Net_Event, b: [16]u8) -> Address {
		if event.version != 0 do return address_v6(b)
		n := (transmute([4]u32)b)[0]
		return address_v4(u8(n >> 24), u8(n >> 16), u8(n >> 8), u8(n))
	}
	r := Engine_Refusal{filter = event.of.filter, local = address(event, event.local), remote = address(event, event.remote), local_port = event.local_port, remote_port = event.remote_port, transport = event.protocol == 6 ? .TCP : .UDP}
	if event.flags & HAS_APP != 0 && event.app.data != nil && event.app.size < 64 * 1024 {
		path := text_of_utf16(event.app.data[:event.app.size])
		r.path = strings.trim_right(path, "\x00")
	}
	e.told(e.told_to, r)
}
