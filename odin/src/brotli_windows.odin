package ice

// Windows has nothing that opens Brotli, and Ice brings no library of its own. Such a body stays packed, and Ice says so.

brotli_can_open :: proc() -> bool { return false }

brotli_open :: proc(data: []u8, limit: int) -> (out: [dynamic]u8, state: Unpack_State) { return nil, .Cut }
