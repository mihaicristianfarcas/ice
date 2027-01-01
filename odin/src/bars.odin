package ice

import "core:math"

// Bytes over time around a line: sent above it, received below. While somebody looks they grow, and as time moves on they
// glide to the left. The same arithmetic as MovingBars in the Swift app, where Core Animation works out what is in between.

BAR_GAP :: 2
SENT_SHADE :: 0.9
RECEIVED_SHADE :: 0.45

Moving_Bars :: struct {
	n:           int,
	now, before: [BAR_COUNT]Bar,
	axis:        Axis,
	move:        Axis_Move,
	start:       f64,
	is_moving:   bool,
	seen:        int,
}

@(private = "file")
bar_at :: proc(bars: []Bar, place: int) -> Bar { return place >= 0 && place < len(bars) ? bars[place] : {} }

@(private = "file")
bar_points :: proc(v, reach: f32) -> f32 { return v > 0 ? max(1.5, v * reach) : 0 }

@(private = "file")
bars_state :: proc(e: ^Explorer, id: Id, bars: []Bar, axis: Axis) -> ^Moving_Bars {
	b := e.bars[id]
	if b == nil {
		if len(e.bars) > 200 {
			stale := make([dynamic]Id, context.temp_allocator)
			for key, old in e.bars do if ui.frame - old.seen > 10 { free(old); append(&stale, key) }
			for key in stale do delete_key(&e.bars, key)
		}
		b = new(Moving_Bars)
		e.bars[id] = b
	}
	defer b.seen = ui.frame
	is_same := b.n == len(bars) && b.axis == axis
	if is_same do for bar, i in bars do if b.now[i] != bar { is_same = false; break }
	if is_same do return b
	// What nobody saw for a while begins where it is now.
	was_seen := b.seen > 0 && ui.frame - b.seen <= 2
	move, leads := axis_move(axis, b.axis)
	b.is_moving = was_seen && leads && b.n == len(bars) && !ui.less_motion
	b.before, b.move, b.start = b.now, move, ui.now
	b.n, b.axis = len(bars), axis
	copy(b.now[:], bars)
	return b
}

bars_draw :: proc(e: ^Explorer, id: Id, bars: []Bar, axis: Axis, area: Rect, reach: f32, color: Color) {
	if len(bars) == 0 || area.w <= 0 do return
	b := bars_state(e, id, bars, axis)
	done: f32 = 1
	if b.is_moving {
		done = bar_curve(f32(ui.now - b.start) / ENTER)
		if done < 1 do ui.moves = true
		else do b.is_moving = false
	}
	kept := gfx.now
	defer gfx.now = kept
	gfx.now.clip = rect_common(gfx.now.clip, area)

	step := area.w / f32(b.n)
	width := clamp(step - 1.5, 1.5, 4)
	middle := area.y + area.h / 2
	up_color, down_color := with_alpha(color, SENT_SHADE), with_alpha(color, RECEIVED_SHADE)
	first := b.is_moving ? -int(math.ceil(max(0, b.move.offset - 0.01))) : 0
	is_squeezed := abs(b.move.scale - 1) > 0.0001
	for place in first ..< b.n {
		to := bar_at(b.now[:b.n], place)
		x := (f32(place) + 0.5) * step
		up, down := bar_points(to.out, reach), bar_points(to.inn, reach)
		if b.is_moving {
			was := axis_before(b.move, f64(place) + 0.5)
			// Squeezed bars don't stand for quite the same moments as before. What was over by then has only moved.
			is_past := is_squeezed && axis_before(b.move, f64(place + 1)) <= f64(b.n - 1)
			from := is_past ? to : bar_at(b.before[:b.n], int(math.floor(was)))
			x = mix(f32(was) * step, x, done)
			up, down = mix(bar_points(from.out, reach), up, done), mix(bar_points(from.inn, reach), down, done)
		}
		left := area.x + x - width / 2
		if up > 0.05 do fill({left, middle - BAR_GAP - up, width, up}, up_color)
		if down > 0.05 do fill({left, middle + BAR_GAP, width, down}, down_color)
	}
}

// The line of a row: its bytes over time around a hairline.
trail :: proc(e: ^Explorer, id: Id, bars: []Bar, axis: Axis, x, y, w: f32) {
	if w <= 0 do return
	fill({x, y - HAIRLINE / 2.0, w, HAIRLINE}, theme.faint)
	bars_draw(e, id, bars, axis, {x, y - 20, w, 40}, 17, theme.text)
}
