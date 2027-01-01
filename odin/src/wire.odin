package ice

import "base:intrinsics"
import "base:runtime"
import "core:encoding/endian"
import "core:mem"
import "core:reflect"

// Anything as bytes, and back: for the socket to the service, for the journal on disk, and for the record.
//
// It follows the types themselves, so nothing has to be written twice. A struct has its length in front and its fields in
// order. New fields go at the end: an older Ice skips them, and a newer one finds them empty. A field with `wire:"-"` stays
// where it is. The bytes can come from a file somebody else wrote, so every length is checked before it is used, and nothing
// is made larger than what is left to read.

WIRE_DEPTH_MAX :: 24

wire_put :: proc(to: ^[dynamic]u8, value: $T) {
	value := value
	put_any(to, &value, type_info_of(T), 0)
}

// False when the bytes aren't one whole T. Then nothing was kept. Otherwise the caller owns it, see `wire_free`.
wire_take :: proc($T: typeid, from: []u8, allocator := context.allocator) -> (value: T, ok: bool) {
	context.allocator = allocator
	r := Wire_Reader{from}
	if take_any(&r, &value, type_info_of(T), 0) do return value, true
	wire_free(&value)
	return {}, false
}

// Lets go of everything `wire_take` made: texts, lists and what pointers lead to.
wire_free :: proc(value: ^$T, allocator := context.allocator) {
	context.allocator = allocator
	free_any(value, type_info_of(T), 0)
	value^ = {}
}

@(private = "file")
Wire_Reader :: struct { bytes: []u8 }

@(private = "file")
is_kept :: proc(tag: string) -> bool { return reflect.struct_tag_get(reflect.Struct_Tag(tag), "wire") != "-" }

@(private = "file")
put_size :: proc(to: ^[dynamic]u8, n: u64) {
	n := n
	for ; n >= 0x80; n >>= 7 do append(to, u8(n) | 0x80)
	append(to, u8(n))
}

@(private = "file")
take_size :: proc(r: ^Wire_Reader) -> (n: u64, ok: bool) {
	for shift := uint(0); shift < 64; shift += 7 {
		if len(r.bytes) == 0 do return
		b := r.bytes[0]
		r.bytes = r.bytes[1:]
		n |= u64(b & 0x7f) << shift
		if b < 0x80 do return n, true
	}
	return
}

// A length: never more than there are bytes left, because everything takes at least one.
@(private = "file")
take_length :: proc(r: ^Wire_Reader) -> (int, bool) {
	n, ok := take_size(r)
	return int(n), ok && n <= u64(len(r.bytes))
}

@(private = "file")
put_any :: proc(to: ^[dynamic]u8, at: rawptr, info: ^runtime.Type_Info, depth: int) {
	assert(depth < WIRE_DEPTH_MAX, "too deep, or it leads back to itself")
	info := runtime.type_info_base(info)
	#partial switch i in info.variant {
	case runtime.Type_Info_Integer, runtime.Type_Info_Enum, runtime.Type_Info_Bit_Set, runtime.Type_Info_Boolean, runtime.Type_Info_Rune:
		n: u64
		mem.copy(&n, at, info.size) // every system Ice runs on begins with the small end
		put_size(to, n)
	case runtime.Type_Info_Float:
		append(to, ..mem.byte_slice(at, info.size))
	case runtime.Type_Info_String:
		s := (cast(^string)at)^
		put_size(to, u64(len(s)))
		append(to, s)
	case runtime.Type_Info_Struct:
		start := len(to)
		append(to, 0, 0, 0, 0)
		for n in 0 ..< i.field_count do if is_kept(i.tags[n]) do put_any(to, rawptr(uintptr(at) + i.offsets[n]), i.types[n], depth + 1)
		endian.unchecked_put_u32le(to[start:], u32(len(to) - start - 4))
	case runtime.Type_Info_Array:
		if is_byte(i.elem) { append(to, ..mem.byte_slice(at, i.count)); return }
		for n in 0 ..< i.count do put_any(to, rawptr(uintptr(at) + uintptr(n * i.elem_size)), i.elem, depth + 1)
	case runtime.Type_Info_Enumerated_Array:
		put_size(to, u64(i.count)) // there may be more of them in a later Ice
		for n in 0 ..< i.count do put_any(to, rawptr(uintptr(at) + uintptr(n * i.elem_size)), i.elem, depth + 1)
	case runtime.Type_Info_Slice, runtime.Type_Info_Dynamic_Array:
		raw := (cast(^runtime.Raw_Slice)at)^ // both begin with where and how many
		elem, elem_size := elem_of(info)
		put_size(to, u64(raw.len))
		if is_byte(elem) { append(to, ..mem.byte_slice(raw.data, raw.len)); return }
		for n in 0 ..< raw.len do put_any(to, rawptr(uintptr(raw.data) + uintptr(n * elem_size)), elem, depth + 1)
	case runtime.Type_Info_Pointer:
		p := (cast(^rawptr)at)^
		append(to, p == nil ? 0 : 1)
		if p != nil do put_any(to, p, i.elem, depth + 1)
	case runtime.Type_Info_Union:
		tag := reflect.get_union_variant_raw_tag(any{at, info.id})
		put_size(to, u64(tag))
		if tag > 0 do put_any(to, at, i.variants[tag - 1], depth + 1)
	case:
		panic("this can’t be written")
	}
}

@(private = "file")
is_byte :: proc(info: ^runtime.Type_Info) -> bool {
	i, is_number := runtime.type_info_base(info).variant.(runtime.Type_Info_Integer)
	return is_number && !i.signed && info.size == 1
}

@(private = "file")
elem_of :: proc(info: ^runtime.Type_Info) -> (^runtime.Type_Info, int) {
	#partial switch i in info.variant {
	case runtime.Type_Info_Slice: return i.elem, i.elem_size
	case runtime.Type_Info_Dynamic_Array: return i.elem, i.elem_size
	}
	return nil, 0
}

@(private = "file")
take_any :: proc(r: ^Wire_Reader, at: rawptr, info: ^runtime.Type_Info, depth: int) -> bool {
	if depth >= WIRE_DEPTH_MAX do return false
	info := runtime.type_info_base(info)
	#partial switch i in info.variant {
	case runtime.Type_Info_Integer, runtime.Type_Info_Bit_Set, runtime.Type_Info_Rune:
		n := take_size(r) or_return
		mem.copy(at, &n, info.size)
	case runtime.Type_Info_Boolean:
		n := take_size(r) or_return
		n = min(n, 1)
		mem.copy(at, &n, info.size)
	case runtime.Type_Info_Enum:
		n := take_size(r) or_return
		// A value that this Ice doesn't know would be an index past the end of some table.
		is_known := false
		for v in i.values do if transmute(u64)v & (~u64(0) >> uint(64 - 8 * info.size)) == n do is_known = true
		if !is_known do return false
		mem.copy(at, &n, info.size)
	case runtime.Type_Info_Float:
		if len(r.bytes) < info.size do return false
		mem.copy(at, raw_data(r.bytes), info.size)
		r.bytes = r.bytes[info.size:]
		// Nothing that counts or measures is ever endless, and one such value spoils every sum it gets into.
		v := info.size == 8 ? (cast(^f64)at)^ : info.size == 4 ? f64((cast(^f32)at)^) : 0
		if !(abs(v) < 1e300) do return false
	case runtime.Type_Info_String:
		n := take_length(r) or_return
		if n == 0 do return true
		bytes := make([]u8, n)
		copy(bytes, r.bytes)
		r.bytes = r.bytes[n:]
		(cast(^string)at)^ = string(bytes)
	case runtime.Type_Info_Struct:
		if len(r.bytes) < 4 do return false
		n := int(endian.unchecked_get_u32le(r.bytes))
		if n > len(r.bytes) - 4 do return false
		inner := Wire_Reader{r.bytes[4:][:n]}
		r.bytes = r.bytes[4 + n:]
		for f in 0 ..< i.field_count {
			if !is_kept(i.tags[f]) do continue
			if len(inner.bytes) == 0 do break // written by an older Ice
			take_any(&inner, rawptr(uintptr(at) + i.offsets[f]), i.types[f], depth + 1) or_return
		}
	case runtime.Type_Info_Array:
		if is_byte(i.elem) {
			if len(r.bytes) < i.count do return false
			mem.copy(at, raw_data(r.bytes), i.count)
			r.bytes = r.bytes[i.count:]
			return true
		}
		for n in 0 ..< i.count do take_any(r, rawptr(uintptr(at) + uintptr(n * i.elem_size)), i.elem, depth + 1) or_return
	case runtime.Type_Info_Enumerated_Array:
		count := take_length(r) or_return
		if count > i.count do return false
		for n in 0 ..< count do take_any(r, rawptr(uintptr(at) + uintptr(n * i.elem_size)), i.elem, depth + 1) or_return
	case runtime.Type_Info_Slice, runtime.Type_Info_Dynamic_Array:
		n := take_length(r) or_return
		if n == 0 do return true
		elem, elem_size := elem_of(info)
		// An element is larger here than in the bytes, so what a short message can ask for has an end of its own.
		if n * elem_size > 256 * 1024 * 1024 do return false
		data, err := mem.alloc(n * elem_size, elem.align)
		if err != nil do return false
		(cast(^runtime.Raw_Slice)at)^ = {data, n}
		if _, is_dynamic := info.variant.(runtime.Type_Info_Dynamic_Array); is_dynamic do (cast(^runtime.Raw_Dynamic_Array)at)^ = {data, n, n, context.allocator}
		if is_byte(elem) {
			mem.copy(data, raw_data(r.bytes), n)
			r.bytes = r.bytes[n:]
			return true
		}
		for k in 0 ..< n do take_any(r, rawptr(uintptr(data) + uintptr(k * elem_size)), elem, depth + 1) or_return
	case runtime.Type_Info_Pointer:
		if len(r.bytes) == 0 do return false
		is_there := r.bytes[0]
		r.bytes = r.bytes[1:]
		if is_there == 0 do return true
		if is_there != 1 || i.elem == nil do return false
		p, err := mem.alloc(i.elem.size, i.elem.align)
		if err != nil do return false
		(cast(^rawptr)at)^ = p
		return take_any(r, p, i.elem, depth + 1)
	case runtime.Type_Info_Union:
		tag := take_size(r) or_return
		if tag > u64(len(i.variants)) do return false
		if tag == 0 do return true
		reflect.set_union_variant_raw_tag(any{at, info.id}, i64(tag))
		return take_any(r, at, i.variants[tag - 1], depth + 1)
	case:
		return false
	}
	return true
}

@(private = "file")
free_any :: proc(at: rawptr, info: ^runtime.Type_Info, depth: int) {
	info := runtime.type_info_base(info)
	#partial switch i in info.variant {
	case runtime.Type_Info_String: delete((cast(^string)at)^)
	case runtime.Type_Info_Struct:
		for n in 0 ..< i.field_count do if is_kept(i.tags[n]) do free_any(rawptr(uintptr(at) + i.offsets[n]), i.types[n], depth + 1)
	case runtime.Type_Info_Array:
		if i.elem.size > 1 do for n in 0 ..< i.count do free_any(rawptr(uintptr(at) + uintptr(n * i.elem_size)), i.elem, depth + 1)
	case runtime.Type_Info_Enumerated_Array:
		if i.elem.size > 1 do for n in 0 ..< i.count do free_any(rawptr(uintptr(at) + uintptr(n * i.elem_size)), i.elem, depth + 1)
	case runtime.Type_Info_Slice, runtime.Type_Info_Dynamic_Array:
		raw := (cast(^runtime.Raw_Slice)at)^
		if raw.data == nil do return
		elem, elem_size := elem_of(info)
		if elem_size > 1 do for n in 0 ..< raw.len do free_any(rawptr(uintptr(raw.data) + uintptr(n * elem_size)), elem, depth + 1)
		mem.free(raw.data)
	case runtime.Type_Info_Pointer:
		p := (cast(^rawptr)at)^
		if p == nil || i.elem == nil do return
		free_any(p, i.elem, depth + 1)
		mem.free(p)
	case runtime.Type_Info_Union:
		if tag := reflect.get_union_variant_raw_tag(any{at, info.id}); tag > 0 do free_any(at, i.variants[tag - 1], depth + 1)
	}
}

// Everything in it anew, for the context's allocator.
wire_copy :: proc(value: $T) -> T {
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, value)
	copied, _ := wire_take(T, bytes[:])
	return copied
}
