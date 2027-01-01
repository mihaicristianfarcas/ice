package ice

import "core:dynlib"
import "core:sync"

// Most Linux systems have the library that opens Brotli, because curl and the browsers use it. Without it such a body
// stays packed, and Ice says so.

@(private = "file")
Brotli :: struct {
	create:  proc "c" (allocate, release, data: rawptr) -> rawptr,
	process: proc "c" (state: rawptr, from_size: ^uint, from: ^[^]u8, to_size: ^uint, to: ^[^]u8, total: ^uint) -> i32,
	destroy: proc "c" (state: rawptr),
}

@(private = "file")
brotli: Brotli
@(private = "file")
brotli_once: sync.Once

brotli_can_open :: proc() -> bool {
	sync.once_do(&brotli_once, proc() {
		library, is_there := dynlib.load_library("libbrotlidec.so.1")
		if !is_there do return
		b: Brotli
		b.create = auto_cast dynlib.symbol_address(library, "BrotliDecoderCreateInstance")
		b.process = auto_cast dynlib.symbol_address(library, "BrotliDecoderDecompressStream")
		b.destroy = auto_cast dynlib.symbol_address(library, "BrotliDecoderDestroyInstance")
		if b.create != nil && b.process != nil && b.destroy != nil do brotli = b
	})
	return brotli.create != nil
}

brotli_open :: proc(data: []u8, limit: int) -> (out: [dynamic]u8, state: Unpack_State) {
	state = .Cut
	if len(data) == 0 || !brotli_can_open() do return
	z := brotli.create(nil, nil, nil)
	if z == nil do return
	defer brotli.destroy(z)
	piece: [16 * 1024]u8 = ---
	from, from_size := raw_data(data), uint(len(data))
	for len(out) < limit {
		to, to_size := raw_data(piece[:]), uint(len(piece))
		result := brotli.process(z, &from_size, &from, &to_size, &to, nil)
		append(&out, ..piece[:min(len(piece) - int(to_size), limit - len(out))])
		if result == 1 do return out, .Whole
		if result != 3 do return // damaged, or the rest is missing
	}
	return out, .Full
}
