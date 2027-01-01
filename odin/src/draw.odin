package ice

import "core:math"
import "core:mem"
import "core:mem/virtual"
import "core:strings"
import "core:unicode/utf8"
import sdl "vendor:sdl3"
import tt "vendor:stb/truetype"

// Everything on screen is a list of textured rectangles from one picture (the atlas), drawn with one call at the end of a
// frame. SDL hands that to Metal, Direct3D, Vulkan or OpenGL, or draws it itself where there is no graphics card.
//
// Views think in points. Rectangles that lie between pixels get soft edges here, so that what moves slowly moves evenly.

Rect :: struct { x, y, w, h: f32 }

rect_has :: proc(r: Rect, x, y: f32) -> bool { return x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h }
rect_inset :: proc(r: Rect, dx, dy: f32) -> Rect { return {r.x + dx, r.y + dy, r.w - 2 * dx, r.h - 2 * dy} }
rect_common :: proc(a, b: Rect) -> Rect {
	x, y := max(a.x, b.x), max(a.y, b.y)
	return {x, y, max(0, min(a.x + a.w, b.x + b.w) - x), max(0, min(a.y + a.h, b.y + b.h) - y)}
}

Face :: enum u8 { Regular, Medium, Code }

@(private = "file", rodata)
INTER_REGULAR := #load("../fonts/Inter-Regular.ttf")
@(private = "file", rodata)
INTER_MEDIUM := #load("../fonts/Inter-Medium.ttf")

@(private = "file")
Font :: struct {
	info:    tt.fontinfo,
	em:      f32, // from a size of 1 to font units
	is_open: bool,
	tried:   bool,
}

@(private = "file")
Glyph :: struct {
	uv:       [4]f32, // in the atlas, 0 to 1
	x, y:     f32, // from the pen to its corner, in pixels
	w, h:     f32,
}

@(private = "file")
Glyph_Key :: struct { glyph: i32, size: u16, font: u8, shift: u8 }

Mark :: enum u8 { White, Corner, Ring, Disc, Chevron, Globe, System, Terminal, Prompt, Check, Down, Up }
@(private = "file")
Mark_Key :: struct { mark: Mark, size: u16 }

// What applies to everything drawn until it is put back: `kept := gfx.now; defer gfx.now = kept`.
Drawing :: struct {
	clip:               Rect, // in points
	alpha:              f32,
	fade_top, fade_end: f32, // how much is hidden past the upper and the lower edge of `fade`, 0 to 1
	fade:               Rect,
	fade_length:        f32,
}

ATLAS_WIDTH, ATLAS_HEIGHT :: 1024, 2048
FALLBACKS_MAX :: 6

Gfx :: struct {
	renderer:         ^sdl.Renderer,
	atlas:            ^sdl.Texture,
	pixels:           []u8, // the same picture on this side. What changed in it goes over once in a frame
	changed:          [2]i32, // the rows that did: from, to
	scale:            f32, // pixels in a point
	size:             [2]f32, // in points
	now:              Drawing,
	vertices:         [dynamic]sdl.Vertex,
	indices:          [dynamic]i32,
	fonts:            [3]Font,
	others:           [FALLBACKS_MAX]Font, // for letters that Inter doesn't have
	glyphs:           map[Glyph_Key]Glyph,
	marks:            map[Mark_Key]Glyph,
	icons:            map[^Icon]Glyph,
	pen, shelf:       [2]i32, // where the next picture goes in the atlas; shelf.x: its height
	is_full:          bool, // the atlas was emptied in the middle of this frame, so it has to be built again
	digit:            [3]f32, // the widest digit of each face
}

gfx: Gfx

gfx_open :: proc(renderer: ^sdl.Renderer, scale: f32) -> bool {
	gfx.renderer, gfx.scale = renderer, scale
	gfx.now.alpha = 1
	gfx.atlas = sdl.CreateTexture(renderer, .RGBA32, .STATIC, ATLAS_WIDTH, ATLAS_HEIGHT)
	if gfx.atlas == nil do return false
	gfx.pixels = make([]u8, ATLAS_WIDTH * ATLAS_HEIGHT * 4)
	sdl.SetTextureBlendMode(gfx.atlas, {.BLEND})
	sdl.SetTextureScaleMode(gfx.atlas, .LINEAR)
	font_open(&gfx.fonts[int(Face.Regular)], INTER_REGULAR)
	font_open(&gfx.fonts[int(Face.Medium)], INTER_MEDIUM)
	font_file(&gfx.fonts[int(Face.Code)], CODE_FONTS)
	if !gfx.fonts[int(Face.Code)].is_open do gfx.fonts[int(Face.Code)] = gfx.fonts[int(Face.Regular)]
	for &f, i in gfx.fonts do for d in '0' ..= '9' do gfx.digit[i] = max(gfx.digit[i], glyph_advance(&f, tt.FindGlyphIndex(&f.info, d)))
	atlas_clear()
	return true
}

gfx_close :: proc() {
	if gfx.atlas != nil do sdl.DestroyTexture(gfx.atlas)
	delete(gfx.pixels); delete(gfx.vertices); delete(gfx.indices); delete(gfx.glyphs); delete(gfx.marks); delete(gfx.icons)
	gfx = {}
}

// A window can move to a screen with another scale.
gfx_rescale :: proc(scale: f32) {
	if scale == gfx.scale do return
	gfx.scale = scale
	atlas_clear()
}

// The driver lost its pictures (a laptop that woke up, a driver that was updated).
gfx_reset :: proc() { atlas_clear() }

gfx_begin :: proc(width, height: f32) {
	gfx.size = {width, height}
	gfx.now = {clip = {0, 0, width, height}, alpha = 1}
	gfx.is_full = false
	clear(&gfx.vertices)
	clear(&gfx.indices)
}

gfx_end :: proc(background: Color) {
	sdl.SetRenderDrawColorFloat(gfx.renderer, background.r, background.g, background.b, 1)
	sdl.RenderClear(gfx.renderer)
	if len(gfx.indices) == 0 do return
	if gfx.changed[1] > 0 {
		place := sdl.Rect{0, gfx.changed[0], ATLAS_WIDTH, gfx.changed[1] - gfx.changed[0]}
		sdl.UpdateTexture(gfx.atlas, &place, &gfx.pixels[int(place.y) * ATLAS_WIDTH * 4], ATLAS_WIDTH * 4)
		gfx.changed = {}
	}
	sdl.RenderGeometry(gfx.renderer, gfx.atlas, raw_data(gfx.vertices), i32(len(gfx.vertices)), raw_data(gfx.indices), i32(len(gfx.indices)))
}

// ── Rectangles ──

@(private = "file")
corner :: proc(x, y, u, v: f32, c: Color, a: f32) -> sdl.Vertex {
	return {{x, y}, {c.r, c.g, c.b, c.a * a}, {u, v}}
}

// How much is left of something at this height, where a list goes on past its edge.
@(private = "file")
fade_at :: proc(y: f32) -> f32 {
	n := &gfx.now
	if n.fade_length <= 0 do return 1
	top := 1 - n.fade_top * (1 - clamp((y - n.fade.y) / n.fade_length, 0, 1))
	end := 1 - n.fade_end * (1 - clamp((n.fade.y + n.fade.h - y) / n.fade_length, 0, 1))
	return top * end
}

// Pixels in, pixels out: cut to the clip, and in pieces where the edge of a list fades.
@(private = "file")
emit :: proc(x0, y0, x1, y1: f32, uv: [4]f32, c: Color) {
	s := gfx.scale
	k := gfx.now.clip
	cx0, cy0, cx1, cy1 := max(x0, k.x * s), max(y0, k.y * s), min(x1, (k.x + k.w) * s), min(y1, (k.y + k.h) * s)
	if cx1 <= cx0 || cy1 <= cy0 || c.a * gfx.now.alpha <= 0.002 do return
	du, dv := (uv[2] - uv[0]) / (x1 - x0), (uv[3] - uv[1]) / (y1 - y0)
	u0, u1 := uv[0] + (cx0 - x0) * du, uv[0] + (cx1 - x0) * du

	cuts := [4]f32{cy0, cy1, cy1, cy1}
	n := 1
	if gfx.now.fade_length > 0 {
		for edge in ([2]f32{(gfx.now.fade.y + gfx.now.fade_length) * s, (gfx.now.fade.y + gfx.now.fade.h - gfx.now.fade_length) * s}) {
			if edge > cuts[n - 1] && edge < cy1 { cuts[n] = edge; n += 1 }
		}
		cuts[n] = cy1
	}
	for i in 0 ..< n {
		a, b := cuts[i], cuts[i + 1]
		fa, fb := fade_at(a / s) * gfx.now.alpha, fade_at(b / s) * gfx.now.alpha
		va, vb := uv[1] + (a - y0) * dv, uv[1] + (b - y0) * dv
		at := i32(len(gfx.vertices))
		append(&gfx.vertices, corner(cx0, a, u0, va, c, fa), corner(cx1, a, u1, va, c, fa), corner(cx1, b, u1, vb, c, fb), corner(cx0, b, u0, vb, c, fb))
		append(&gfx.indices, at, at + 1, at + 2, at, at + 2, at + 3)
	}
}

@(private = "file")
Piece :: struct { from, to, cover: f32 }

// A stretch in pixels as what is covered whole, and what is covered in part at both ends.
@(private = "file")
pieces :: proc(a, b: f32) -> (list: [3]Piece, n: int) {
	first, last := math.ceil(a - 0.004), math.floor(b + 0.004)
	if first > last { // inside of one pixel
		list[0] = {math.floor(a), math.floor(a) + 1, b - a}
		return list, 1
	}
	if first - a > 0.004 { list[n] = {first - 1, first, first - a}; n += 1 }
	if last > first { list[n] = {first, last, 1}; n += 1 }
	if b - last > 0.004 { list[n] = {last, last + 1, b - last}; n += 1 }
	return
}

fill :: proc(r: Rect, c: Color) {
	if r.w <= 0 || r.h <= 0 do return
	s := gfx.scale
	middle := white_uv()
	xs, nx := pieces(r.x * s, (r.x + r.w) * s)
	ys, ny := pieces(r.y * s, (r.y + r.h) * s)
	for y in ys[:ny] do for x in xs[:nx] do emit(x.from, y.from, x.to, y.to, middle, with_alpha(c, x.cover * y.cover))
}

@(private = "file")
snap :: proc(v: f32) -> f32 { return math.round(v * gfx.scale) }

// One white pixel of the atlas, for everything that is one colour.
@(private = "file")
white_uv :: proc() -> [4]f32 {
	uv := mark_glyph(.White, 4).uv
	x, y := (uv[0] + uv[2]) / 2, (uv[1] + uv[3]) / 2
	return {x, y, x, y}
}

// Four corners from the atlas, each turned the right way.
@(private = "file")
corners :: proc(x0, y0, x1, y1, r: f32, uv: [4]f32, c: Color) {
	u, v, u_end, v_end := uv[0], uv[1], uv[2], uv[3]
	emit(x0, y0, x0 + r, y0 + r, {u, v, u_end, v_end}, c)
	emit(x1 - r, y0, x1, y0 + r, {u_end, v, u, v_end}, c)
	emit(x0, y1 - r, x0 + r, y1, {u, v_end, u_end, v}, c)
	emit(x1 - r, y1 - r, x1, y1, {u_end, v_end, u, v}, c)
}

fill_round :: proc(rect: Rect, radius: f32, c: Color) {
	if rect.w <= 0 || rect.h <= 0 do return
	r := snap(min(radius, rect.w / 2, rect.h / 2))
	if r < 1 { fill(rect, c); return }
	x0, y0, x1, y1 := snap(rect.x), snap(rect.y), snap(rect.x + rect.w), snap(rect.y + rect.h)
	corners(x0, y0, x1, y1, r, mark_glyph(.Corner, u16(r)).uv, c)
	white := white_uv()
	emit(x0 + r, y0, x1 - r, y0 + r, white, c)
	emit(x0, y0 + r, x1, y1 - r, white, c)
	emit(x0 + r, y1 - r, x1 - r, y1, white, c)
}

// A line of one point just inside the edge.
stroke_round :: proc(rect: Rect, radius: f32, c: Color) {
	r, line := snap(radius), max(1, snap(1))
	x0, y0, x1, y1 := snap(rect.x), snap(rect.y), snap(rect.x + rect.w), snap(rect.y + rect.h)
	corners(x0, y0, x1, y1, r, mark_glyph(.Ring, u16(r)).uv, c)
	white := white_uv()
	emit(x0 + r, y0, x1 - r, y0 + line, white, c)
	emit(x0 + r, y1 - line, x1 - r, y1, white, c)
	emit(x0, y0 + r, x0 + line, y1 - r, white, c)
	emit(x1 - line, y0 + r, x1, y1 - r, white, c)
}

SHADOW_REACH :: 48
@(private = "file")
SHADOW_STEPS :: 24
// The one shadow, under what floats above a page. Soft enough that a few plain steps are as good as a picture of it.
floating :: proc(rect: Rect) {
	white := white_uv()
	reach: f32 = SHADOW_REACH
	cover :: proc(d: f32) -> f32 { return 1 / (1 + math.exp(d / 6.6)) }
	quad :: proc(p: [4][2]f32, a: [4]f32, uv: [4]f32) {
		at := i32(len(gfx.vertices))
		for point, i in p do append(&gfx.vertices, corner(point.x * gfx.scale, point.y * gfx.scale, uv[0], uv[1], {0, 0, 0, 0.18}, a[i] * gfx.now.alpha))
		append(&gfx.indices, at, at + 1, at + 2, at, at + 2, at + 3)
	}
	// Rings around the box, from the inside out: each side, and a quarter turn at each corner.
	r := Rect{rect.x, rect.y + 8, rect.w, rect.h}
	inner: f32 = min(PANEL_CORNER, r.w / 2, r.h / 2)
	box := rect_inset(r, inner, inner)
	middle := cover(-inner)
	quad({{box.x, box.y}, {box.x + box.w, box.y}, {box.x + box.w, box.y + box.h}, {box.x, box.y + box.h}}, {middle, middle, middle, middle}, white)
	ends := [4][2]f32{{box.x + box.w, box.y + box.h}, {box.x, box.y + box.h}, {box.x, box.y}, {box.x + box.w, box.y}}
	TURNS :: 8
	for i in 0 ..< SHADOW_STEPS {
		near, far := (inner + reach) * f32(i) / SHADOW_STEPS, (inner + reach) * f32(i + 1) / SHADOW_STEPS
		a, b := cover(near - inner), i == SHADOW_STEPS - 1 ? 0 : cover(far - inner)
		for end, k in ends {
			from := f32(k) * math.PI / 2
			for t in 0 ..< TURNS {
				t0, t1 := from + math.PI / 2 * f32(t) / TURNS, from + math.PI / 2 * f32(t + 1) / TURNS
				d0, d1 := [2]f32{math.cos(t0), math.sin(t0)}, [2]f32{math.cos(t1), math.sin(t1)}
				quad({end + d0 * near, end + d0 * far, end + d1 * far, end + d1 * near}, {a, b, b, a}, white)
			}
			// The side between this corner and the next.
			d := [2]f32{math.cos(from + math.PI / 2), math.sin(from + math.PI / 2)}
			next := ends[(k + 1) % 4]
			quad({end + d * near, end + d * far, next + d * far, next + d * near}, {a, b, b, a}, white)
		}
	}
}

mark :: proc(m: Mark, r: Rect, c: Color) {
	s := gfx.scale
	g := mark_glyph(m, u16(math.ceil(r.w * s)))
	emit(r.x * s, r.y * s, (r.x + r.w) * s, (r.y + r.h) * s, g.uv, c)
}

disc :: proc(x, y, diameter: f32, c: Color) {
	if diameter < 0.2 do return
	s := gfx.scale
	g := mark_glyph(.Disc, u16(32 * s))
	r := diameter / 2
	emit((x - r) * s, (y - r) * s, (x + r) * s, (y + r) * s, g.uv, c)
}

// An app's icon, or a quiet tile with a prompt for programs that have none.
app_icon :: proc(icon: ^Icon, x, y, size: f32) {
	s := gfx.scale
	x0, y0, w := snap(x), snap(y), snap(size)
	if icon == nil || len(icon.pixels) == 0 {
		inset := math.round(w * 0.06)
		emit(x0 + inset, y0 + inset, x0 + w - inset, y0 + w - inset, mark_glyph(.Terminal, u16(w)).uv, Color{0.85, 0.86, 0.87, 1})
		emit(x0 + inset, y0 + inset, x0 + w - inset, y0 + w - inset, mark_glyph(.Prompt, u16(w)).uv, Color{0.13, 0.14, 0.16, 1})
		return
	}
	g, is_known := gfx.icons[icon]
	if !is_known {
		n := i32(math.round(ICON * s))
		pixels := icon_scaled(icon, int(n))
		g = {uv = atlas_put(raw_data(pixels), n, n), w = f32(n), h = f32(n)}
		gfx.icons[icon] = g
	}
	emit(x0, y0, x0 + w, y0 + w, g.uv, {1, 1, 1, 1})
}

// ── The atlas ──

@(private = "file")
atlas_clear :: proc() {
	clear(&gfx.glyphs)
	clear(&gfx.marks)
	clear(&gfx.icons)
	gfx.pen, gfx.shelf = {1, 1}, {}
	gfx.is_full = true
	// White that covers nothing, so that nothing shines through between two pictures. The alpha isn't multiplied into the
	// colours: SDL's own renderer, which draws where there is no graphics card, would do it twice.
	for i := 0; i < len(gfx.pixels); i += 4 do gfx.pixels[i], gfx.pixels[i + 1], gfx.pixels[i + 2], gfx.pixels[i + 3] = 255, 255, 255, 0
	gfx.changed = {0, ATLAS_HEIGHT}
}

@(private = "file")
atlas_put :: proc(pixels: [^]u8, w, h: i32) -> [4]f32 {
	if gfx.pen.x + w + 1 > ATLAS_WIDTH {
		gfx.pen = {1, gfx.pen.y + gfx.shelf.x + 1}
		gfx.shelf.x = 0
	}
	if gfx.pen.y + h + 1 > ATLAS_HEIGHT {
		atlas_clear()
		if w + 2 > ATLAS_WIDTH || h + 2 > ATLAS_HEIGHT do return {}
	}
	for y in 0 ..< int(h) do mem.copy(&gfx.pixels[((int(gfx.pen.y) + y) * ATLAS_WIDTH + int(gfx.pen.x)) * 4], &pixels[y * int(w) * 4], int(w) * 4)
	if gfx.changed[1] == 0 do gfx.changed = {gfx.pen.y, gfx.pen.y + h}
	else do gfx.changed = {min(gfx.changed[0], gfx.pen.y), max(gfx.changed[1], gfx.pen.y + h)}
	at := gfx.pen
	gfx.pen.x += w + 1
	gfx.shelf.x = max(gfx.shelf.x, h)
	return {f32(at.x) / ATLAS_WIDTH, f32(at.y) / ATLAS_HEIGHT, f32(at.x + w) / ATLAS_WIDTH, f32(at.y + h) / ATLAS_HEIGHT}
}

@(private = "file")
mark_glyph :: proc(m: Mark, pixels_wide: u16) -> Glyph {
	size := max(1, pixels_wide)
	key := Mark_Key{m, size}
	if g, is_known := gfx.marks[key]; is_known do return g
	n := int(size)
	pixels := make([]u8, n * n * 4, context.temp_allocator)
	for y in 0 ..< n do for x in 0 ..< n {
		cover: f32
		for i in 0 ..< 16 do cover += mark_cover(m, f32(x) + (f32(i % 4) + 0.5) / 4, f32(y) + (f32(i / 4) + 0.5) / 4, f32(n)) / 16
		v := u8(clamp(cover, 0, 1) * 255 + 0.5)
		for k in 0 ..< 3 do pixels[(y * n + x) * 4 + k] = 255
		pixels[(y * n + x) * 4 + 3] = v
	}
	g := Glyph{uv = atlas_put(raw_data(pixels), i32(n), i32(n)), w = f32(n), h = f32(n)}
	gfx.marks[key] = g
	return g
}

// Whether a point belongs to a mark that is `n` pixels large.
@(private = "file")
mark_cover :: proc(m: Mark, x, y, n: f32) -> f32 {
	near :: proc(x, y, ax, ay, bx, by, half: f32) -> f32 {
		dx, dy := bx - ax, by - ay
		t := clamp(((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy), 0, 1)
		return math.hypot(x - ax - t * dx, y - ay - t * dy) <= half ? 1 : 0
	}
	u, v := x / n, y / n
	switch m {
	case .White: return 1
	case .Corner: return math.hypot(n - x, n - y) <= n ? 1 : 0
	case .Ring:
		d := math.hypot(n - x, n - y)
		return d <= n && d >= n - gfx.scale ? 1 : 0
	case .Disc: return math.hypot(u - 0.5, v - 0.5) <= 0.5 ? 1 : 0
	case .Chevron: return max(near(u, v, 0.61, 0.2, 0.33, 0.5, 0.045), near(u, v, 0.33, 0.5, 0.61, 0.8, 0.045))
	case .Globe:
		cx, cy := u - 0.5, v - 0.5
		d := math.hypot(cx, cy)
		if d > 0.36 do return 0
		if d > 0.305 do return 1
		oval := math.hypot(cx / 0.16, cy / 0.335)
		if oval > 0.84 && oval < 1.16 do return 1
		return abs(cy) < 0.027 || abs(cx) < 0.027 ? 1 : 0
	case .System:
		when ODIN_OS == .Windows {
			if u < 0.17 || u > 0.83 || v < 0.17 || v > 0.83 do return 0
			return abs(u - 0.5) > 0.028 && abs(v - 0.5) > 0.028 ? 1 : 0
		} else {
			return mark_cover(.Prompt, x, y, n)
		}
	case .Terminal:
		dx, dy := abs(u - 0.5) - 0.36, abs(v - 0.5) - 0.36
		return math.hypot(max(0, dx), max(0, dy)) <= 0.14 ? 1 : 0
	case .Prompt:
		return max(near(u, v, 0.22, 0.27, 0.36, 0.38, 0.035), near(u, v, 0.36, 0.38, 0.22, 0.49, 0.035), near(u, v, 0.44, 0.5, 0.62, 0.5, 0.035))
	case .Up: return mark_cover(.Down, x, n - y, n)
	case .Down: return max(near(u, v, 0.12, 0.33, 0.5, 0.69, 0.07), near(u, v, 0.5, 0.69, 0.88, 0.33, 0.07))
	case .Check: return max(near(u, v, 0.22, 0.53, 0.42, 0.72, 0.055), near(u, v, 0.42, 0.72, 0.78, 0.29, 0.055))
	}
	return 0
}

// ── Words ──

when ODIN_OS == .Darwin {
	@(private = "file")
	CODE_FONTS := []string{"/System/Library/Fonts/SFNSMono.ttf", "/System/Library/Fonts/Menlo.ttc"}
	@(private = "file")
	OTHER_FONTS := []string{"/System/Library/Fonts/Helvetica.ttc", "/System/Library/Fonts/Hiragino Sans GB.ttc", "/System/Library/Fonts/Supplemental/Arial Unicode.ttf", "/System/Library/Fonts/Apple Symbols.ttf"}
} else when ODIN_OS == .Windows {
	@(private = "file")
	CODE_FONTS := []string{"C:\\Windows\\Fonts\\CascadiaMono.ttf", "C:\\Windows\\Fonts\\consola.ttf"}
	@(private = "file")
	OTHER_FONTS := []string{"C:\\Windows\\Fonts\\segoeui.ttf", "C:\\Windows\\Fonts\\msyh.ttc", "C:\\Windows\\Fonts\\YuGothR.ttc", "C:\\Windows\\Fonts\\malgun.ttf", "C:\\Windows\\Fonts\\seguisym.ttf"}
} else {
	@(private = "file")
	CODE_FONTS := []string{"/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/TTF/DejaVuSansMono.ttf", "/usr/share/fonts/dejavu-sans-mono-fonts/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf", "/usr/share/fonts/noto/NotoSansMono-Regular.ttf"}
	@(private = "file")
	OTHER_FONTS := []string{"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/noto/NotoSans-Regular.ttf"}
}

@(private = "file")
font_open :: proc(f: ^Font, bytes: []u8) -> bool {
	at := tt.GetFontOffsetForIndex(raw_data(bytes), 0)
	if at < 0 || !tt.InitFont(&f.info, raw_data(bytes), at) do return false
	f.em, f.is_open = tt.ScaleForMappingEmToPixels(&f.info, 1), true
	return true
}

// The first of these that is there. It stays open for as long as Ice runs, and only the parts that are looked at are
// loaded: a font with every script in it has 20 MB.
@(private = "file")
font_file :: proc(f: ^Font, paths: []string) {
	for path in paths {
		if bytes, err := virtual.map_file(path, {.Read}); err == nil {
			if font_open(f, bytes) do return
			virtual.unmap_file(bytes)
		}
	}
}

@(private = "file")
glyph_advance :: proc(f: ^Font, glyph: i32) -> f32 {
	advance, bearing: i32
	tt.GetGlyphHMetrics(&f.info, glyph, &advance, &bearing)
	return f32(advance) * f.em
}

// Which font has a letter: 0 to 2 are the faces, from 3 on the others. Those are only read when a letter needs them.
@(private = "file")
find_glyph :: proc(face: Face, r: rune) -> (font: ^Font, index: u8, glyph: i32) {
	font = &gfx.fonts[int(face)]
	glyph = tt.FindGlyphIndex(&font.info, r)
	if glyph != 0 || r < 0x80 do return font, u8(face), glyph
	for i in 0 ..< min(len(OTHER_FONTS), FALLBACKS_MAX) {
		other := &gfx.others[i]
		if !other.tried {
			other.tried = true
			font_file(other, OTHER_FONTS[i:i + 1])
		}
		if !other.is_open do continue
		if g := tt.FindGlyphIndex(&other.info, r); g != 0 do return other, u8(3 + i), g
	}
	return font, u8(face), 0
}

@(private = "file")
is_digit :: proc(r: rune) -> bool { return r >= '0' && r <= '9' }

// Walks along a line of text and says where each letter stands, in points. Digits all get the same room, so a number that
// counts on doesn't make the words after it tremble.
@(private = "file")
Walk :: struct { text: string, style: Style, x: f32, before: i32, before_font: u8, is_tabular: bool }

@(private = "file")
walk :: proc(w: ^Walk) -> (font: ^Font, index: u8, glyph: i32, x: f32, ok: bool) {
	if len(w.text) == 0 do return
	r, n := utf8.decode_rune_in_string(w.text)
	w.text = w.text[n:]
	font, index, glyph = find_glyph(w.style.face, r)
	size := w.style.size
	if w.before != 0 && w.before_font == index do w.x += f32(tt.GetGlyphKernAdvance(&font.info, w.before, glyph)) * font.em * size
	x = w.x
	advance := glyph_advance(font, glyph) * size
	if w.is_tabular && is_digit(r) && index < 3 {
		room := gfx.digit[index] * size
		x += (room - advance) / 2
		advance = room
		w.before = 0
	} else {
		w.before, w.before_font = glyph, index
	}
	w.x += advance + tracking(w.style)
	return font, index, glyph, x, true
}

// Inter is a little wider than the system's font at small sizes, and looser in large ones.
@(private = "file")
tracking :: proc(s: Style) -> f32 { return s.face == .Code ? 0 : s.size >= 20 ? -0.032 * s.size : s.size <= 11 ? 0.004 * s.size : -0.003 * s.size }

text_width :: proc(text: string, style: Style, is_tabular := false) -> f32 {
	w := Walk{text = text, style = style, is_tabular = is_tabular}
	for { if _, _, _, _, ok := walk(&w); !ok do break }
	return w.x
}

// `y` is the middle of the line, where capital letters are centred. Returns how wide it was.
text_draw :: proc(text: string, x, y: f32, style: Style, c: Color, is_tabular := false) -> f32 {
	w := Walk{text = text, style = style, is_tabular = is_tabular}
	s := gfx.scale
	base := math.round((y + 0.3636 * style.size) * s)
	for {
		font, index, glyph, at, ok := walk(&w)
		if !ok do break
		pen := (x + at) * s
		whole := math.floor(pen)
		shift := u8(min(3, (pen - whole) * 4))
		g := letter(font, index, glyph, style.size * s, shift)
		if g.w > 0 do emit(whole + g.x, base + g.y, whole + g.x + g.w, base + g.y + g.h, g.uv, c)
	}
	return w.x
}

@(private = "file")
letter :: proc(f: ^Font, index: u8, glyph: i32, pixels: f32, shift: u8) -> Glyph {
	key := Glyph_Key{glyph, u16(math.round(pixels * 16)), index, shift}
	if g, is_known := gfx.glyphs[key]; is_known do return g
	size := f.em * pixels
	x0, y0, x1, y1: i32
	tt.GetGlyphBitmapBoxSubpixel(&f.info, glyph, size, size, f32(shift) / 4, 0, &x0, &y0, &x1, &y1)
	g := Glyph{x = f32(x0), y = f32(y0), w = f32(x1 - x0), h = f32(y1 - y0)}
	w, h := x1 - x0, y1 - y0
	if w > 0 && h > 0 && w < 512 && h < 512 {
		cover := make([]u8, int(w * h), context.temp_allocator)
		tt.MakeGlyphBitmapSubpixel(&f.info, raw_data(cover), w, h, w, size, size, f32(shift) / 4, 0, glyph)
		pixels4 := make([]u8, int(w * h * 4), context.temp_allocator)
		for v, i in cover {
			// Half covered pixels a little stronger. Otherwise thin strokes look thinner than they are.
			strong := u8(math.pow(f32(v) / 255, 0.82) * 255 + 0.5)
			for k in 0 ..< 3 do pixels4[i * 4 + k] = 255
			pixels4[i * 4 + 3] = strong
		}
		g.uv = atlas_put(raw_data(pixels4), w, h)
	} else {
		g.w, g.h = 0, 0
	}
	gfx.glyphs[key] = g
	return g
}

Cut :: enum { End, Middle }

// As much of it as fits, with an ellipsis for the rest.
text_fit :: proc(text: string, style: Style, width: f32, cut := Cut.End, is_tabular := false) -> string {
	if text_width(text, style, is_tabular) <= width do return text
	runes := utf8.string_to_runes(text, context.temp_allocator)
	room := width - text_width("…", style)
	low, high := 0, len(runes)
	piece :: proc(runes: []rune, n: int, cut: Cut) -> (head, tail: []rune) {
		if cut == .End do return runes[:n], nil
		return runes[:(n + 1) / 2], runes[len(runes) - n / 2:]
	}
	for low < high {
		n := (low + high + 1) / 2
		head, tail := piece(runes, n, cut)
		w := text_width(utf8.runes_to_string(head, context.temp_allocator), style, is_tabular) + text_width(utf8.runes_to_string(tail, context.temp_allocator), style, is_tabular)
		if w <= room do low = n
		else do high = n - 1
	}
	head, tail := piece(runes, low, cut)
	return strings.concatenate({strings.trim_right_space(utf8.runes_to_string(head, context.temp_allocator)), "…", utf8.runes_to_string(tail, context.temp_allocator)}, context.temp_allocator)
}

// Lines of running text. A word that is wider than a line, a path for one, goes on wherever it has to.
text_wrap :: proc(text: string, style: Style, width: f32) -> []string {
	lines := make([dynamic]string, context.temp_allocator)
	start, last_space, i := 0, -1, 0
	for i < len(text) {
		_, n := utf8.decode_rune_in_string(text[i:])
		if text[i] == '\n' {
			append(&lines, text[start:i])
			start, last_space = i + 1, -1
		} else {
			if text[i] == ' ' do last_space = i
			if i > start && text_width(text[start:i + n], style) > width && text[i] != ' ' {
				if last_space > start {
					append(&lines, text[start:last_space])
					start, last_space = last_space + 1, -1
				} else {
					append(&lines, text[start:i])
					start = i
				}
			}
		}
		i += n
	}
	append(&lines, text[start:])
	return lines[:]
}
