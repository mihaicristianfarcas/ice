package ice

// Every Mac can open Brotli.

foreign import compression "system:compression"

@(private = "file")
Compression_Stream :: struct {
	to:        [^]u8,
	to_size:   uint,
	from:      [^]u8,
	from_size: uint,
	state:     rawptr,
}

@(private = "file")
BROTLI :: 0xb02

@(private = "file")
foreign compression {
	compression_stream_init :: proc(stream: ^Compression_Stream, operation, algorithm: i32) -> i32 ---
	compression_stream_process :: proc(stream: ^Compression_Stream, flags: i32) -> i32 ---
	compression_stream_destroy :: proc(stream: ^Compression_Stream) -> i32 ---
}

brotli_can_open :: proc() -> bool { return true }

brotli_open :: proc(data: []u8, limit: int) -> (out: [dynamic]u8, state: Unpack_State) {
	state = .Cut
	z: Compression_Stream
	if len(data) == 0 || compression_stream_init(&z, 1, BROTLI) != 0 do return
	defer compression_stream_destroy(&z)
	piece: [16 * 1024]u8 = ---
	z.from, z.from_size = raw_data(data), uint(len(data))
	for len(out) < limit {
		z.to, z.to_size = raw_data(piece[:]), len(piece)
		result := compression_stream_process(&z, 1)
		count := len(piece) - int(z.to_size)
		append(&out, ..piece[:min(count, limit - len(out))])
		if result == 1 do return out, .Whole
		if result != 0 || count == 0 do return
	}
	return out, .Full
}
