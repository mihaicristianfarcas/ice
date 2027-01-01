package ice

import "core:math"

// Motion is worked out from the frame's clock, never from how many frames there were. All of it can be turned around at any
// point, and all of it says when it has arrived, so that Ice can go back to sleep.

// Goes to its target without a bounce, and keeps its speed when the target changes on the way.
Spring :: struct { value, speed, target: f32 }

MOVE :: 0.38
MOVE_HURRIED :: 0.24

spring_step :: proc(s: ^Spring, dt: f32, seconds: f32) -> (moves: bool) {
	if s.value == s.target && s.speed == 0 do return false
	w := 2 * math.PI / seconds
	d := s.value - s.target
	e := math.exp(-w * dt)
	k := s.speed + w * d
	s.value = s.target + (d + k * dt) * e
	s.speed = (s.speed - w * k * dt) * e
	if abs(s.value - s.target) < 0.0006 && abs(s.speed) < 0.02 do s.value, s.speed = s.target, 0
	return s.value != s.target
}

FAST :: 0.15
ENTER :: 0.24
AFTER :: 0.12 // what comes waits until what was there has stepped aside

// Something that is there or isn't, and fades in between.
Fade :: struct {
	from, to: f32,
	start:    f64,
	seconds:  f32,
	seen:     int, // the last frame that asked for it
}

fade_value :: proc(f: Fade, now: f64) -> f32 {
	if f.seconds <= 0 do return f.to
	t := clamp(f32(now - f.start) / f.seconds, 0, 1)
	return f.from + (f.to - f.from) * (1 - (1 - t) * (1 - t) * (1 - t))
}

fade_is_moving :: proc(f: Fade, now: f64) -> bool { return f.from != f.to && now < f.start + f64(f.seconds) }

fade_to :: proc(f: ^Fade, to: f32, now: f64, seconds: f32, delay: f32 = 0) {
	if f.to == to do return
	f^ = {from = fade_value(f^, now), to = to, start = now + f64(delay), seconds = seconds, seen = f.seen}
}

// The curve bars move along: cubic-bezier(0.2, 0, 0, 1).
bar_curve :: proc(t: f32) -> f32 {
	if t <= 0 do return 0
	if t >= 1 do return 1
	low, high: f32 = 0, 1
	u := t
	for _ in 0 ..< 14 {
		x := 3 * (1 - u) * (1 - u) * u * 0.2 + u * u * u
		if x < t do low = u
		else do high = u
		u = (low + high) / 2
	}
	return 3 * (1 - u) * u * u + u * u * u
}

mix :: proc(from, to, amount: f32) -> f32 { return from + (to - from) * amount }

// 0 before `start`, 1 after `end`, straight in between.
ramp :: proc(value, start, end: f32) -> f32 { return clamp((value - start) / (end - start), 0, 1) }
