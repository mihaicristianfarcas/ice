package ice

// Every size and colour in the app, the same as in Ice/Design/Theme.swift. If a view needs a value that isn't here, it uses
// the nearest one.

Color :: [4]f32

Colors :: struct {
	page:      Color,
	surface:   Color, // buttons at rest, the row under the pointer
	raised:    Color, // buttons under the pointer, the row the arrow keys are on, what floats
	text:      Color,
	muted:     Color,
	faint:     Color, // lines and marks only, never words
	accent:    Color, // chosen or current
	attention: Color, // worth a look
	danger:    Color, // blocked or harmful
}

@(private = "file")
hex :: proc(v: u32) -> Color { return {f32(v >> 16 & 0xff) / 255, f32(v >> 8 & 0xff) / 255, f32(v & 0xff) / 255, 1} }

colors_light :: proc() -> Colors {
	return {hex(0xF7F8F9), hex(0xEAEDEF), hex(0xDDE2E6), hex(0x15181C), hex(0x5D646D), hex(0xB4BBC2), hex(0x0966AF), hex(0x945400), hex(0xBD2923)}
}

colors_dark :: proc() -> Colors {
	return {hex(0x14171A), hex(0x21262B), hex(0x2E343A), hex(0xEEF1F4), hex(0x9AA3AC), hex(0x4C545C), hex(0x5BB8FF), hex(0xF0A63C), hex(0xFF7A72)}
}

theme: Colors

with_alpha :: proc(c: Color, a: f32) -> Color { return {c.r, c.g, c.b, c.a * a} }
mix_color :: proc(a, b: Color, t: f32) -> Color { return a + (b - a) * t }

// Type: four sizes, two weights.
Style :: struct { face: Face, size: f32 }
TITLE :: Style{.Medium, 22}
BODY :: Style{.Regular, 13}
NAME :: Style{.Medium, 13}
SMALL :: Style{.Regular, 11}
CODE :: Style{.Code, 12}

// Space
TIGHT :: 4 // a name and its detail
NEAR :: 12 // things that belong together
APART :: 20 // groups on one page
SECTION :: 40 // parts of a page
MARGIN :: 56 // the page's side margins. The back button lives in the left one
CORNER :: 8
PANEL_CORNER :: 14

// Size
CONTROL :: 28
HEADING :: 32
ICON :: 24
MARK :: 8
CHOSEN_MARK :: 12
MARK_GAP :: 2
COLUMN :: 760 // the widest anything to read gets
MEASURE :: 520 // the widest running text gets

TITLE_LINE :: 27
TITLE_LEADING :: 6
BODY_LINE :: 16
SMALL_LINE :: 14

PRESS_SCALE :: 0.97
DISABLED :: 0.45

// The page
HEAD_TOP :: 54
LIST_TOP :: 112
FOOTER :: 64
WINDOW_WIDTH, WINDOW_HEIGHT :: 1120, 700
WINDOW_MIN_WIDTH, WINDOW_MIN_HEIGHT :: 820, 520

// The parts of a line. A row and the top of a trace are the same line at two ends of one motion.
HAIRLINE :: 1
THICKNESS :: 1.5
ROW :: 52
NAME_RISE :: (SMALL_LINE + TIGHT) / 2.0
DETAIL_DROP :: (BODY_LINE + TIGHT) / 2.0
NAME_WIDTH :: 196
HOST_WIDTH :: 232
STOP_WIDTH :: 112
TRACE_LINE :: 72
TRACE_HEIGHT :: 128
TALK_SHARE :: 0.42
