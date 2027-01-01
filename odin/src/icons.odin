package ice

import "core:math"
import "core:slice"

// An app's icon as the system draws it. They are read on the monitor's thread, once for each app, and stay.
Icon :: struct {
	pixels: []u8, // premultiplied RGBA
	size:   int,
}

ICON_PIXELS :: 96

icon_free :: proc(icon: ^Icon) {
	if icon == nil do return
	delete(icon.pixels)
	free(icon)
}

// In the size it is drawn at, with straight alpha. Each pixel is the mean of what it covers, so that small icons stay calm.
icon_scaled :: proc(icon: ^Icon, n: int) -> []u8 {
	to := make([]u8, n * n * 4, context.temp_allocator)
	step := f32(icon.size) / f32(n)
	for y in 0 ..< n do for x in 0 ..< n {
		x0, y0, x1, y1 := f32(x) * step, f32(y) * step, f32(x + 1) * step, f32(y + 1) * step
		sum: [4]f32
		weight: f32
		for sy in int(y0) ..< min(icon.size, int(math.ceil(y1))) do for sx in int(x0) ..< min(icon.size, int(math.ceil(x1))) {
			w := (min(x1, f32(sx + 1)) - max(x0, f32(sx))) * (min(y1, f32(sy + 1)) - max(y0, f32(sy)))
			if w <= 0 do continue
			at := (sy * icon.size + sx) * 4
			for k in 0 ..< 4 do sum[k] += f32(icon.pixels[at + k]) * w
			weight += w
		}
		if weight <= 0 || sum[3] <= 0 do continue
		at := (y * n + x) * 4
		for k in 0 ..< 3 do to[at + k] = u8(clamp(sum[k] / sum[3] * 255 + 0.5, 0, 255))
		to[at + 3] = u8(clamp(sum[3] / weight + 0.5, 0, 255))
	}
	return to
}

// From straight alpha, which is how files keep it.
icon_make :: proc(pixels: []u8, size: int, is_premultiplied: bool) -> ^Icon {
	if size <= 0 || len(pixels) != size * size * 4 do return nil
	icon := new(Icon)
	icon.pixels, icon.size = slice.clone(pixels), size
	if !is_premultiplied do for i := 0; i < len(pixels); i += 4 {
		a := u32(icon.pixels[i + 3])
		for k in 0 ..< 3 do icon.pixels[i + k] = u8(u32(icon.pixels[i + k]) * a / 255)
	}
	return icon
}
