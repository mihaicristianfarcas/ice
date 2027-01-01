package ice

import "core:strings"
import "core:unicode/utf8"
import sdl "vendor:sdl3"

// One line that can be typed in: the search, and what settings ask for.

FIELD_MAX :: 200

Field :: struct {
	text:   [dynamic]u8,
	caret:  int, // in bytes
	anchor: int, // the other end of what is selected
	typed_at: f64, // the caret stays on while somebody types
	is_dragged: bool, // the pointer is held down in it
}

field_text :: proc(f: ^Field) -> string { return string(f.text[:]) }
field_free :: proc(f: ^Field) { delete(f.text) }

field_set :: proc(f: ^Field, text: string) {
	clear(&f.text)
	append(&f.text, text)
	f.caret, f.anchor = len(f.text), len(f.text)
}

@(private = "file")
field_cut :: proc(f: ^Field) -> bool {
	a, b := min(f.caret, f.anchor), max(f.caret, f.anchor)
	if a == b do return false
	remove_range(&f.text, a, b)
	f.caret, f.anchor = a, a
	return true
}

field_type :: proc(f: ^Field, text: string) {
	field_cut(f)
	clean := visible(text, FIELD_MAX)
	if len(f.text) + len(clean) > FIELD_MAX do return
	inject_at(&f.text, f.caret, ..transmute([]u8)clean)
	f.caret += len(clean)
	f.anchor = f.caret
	f.typed_at = ui.now
}

@(private = "file")
field_step :: proc(f: ^Field, delta: int, by_word: bool) -> int {
	s := field_text(f)
	at := f.caret
	for {
		if delta < 0 {
			if at == 0 do return 0
			_, n := utf8.decode_last_rune_in_string(s[:at])
			at -= n
			if !by_word || at == 0 || s[at - 1] == ' ' && s[at] != ' ' do return at
		} else {
			if at >= len(s) do return len(s)
			_, n := utf8.decode_rune_in_string(s[at:])
			at += n
			if !by_word || at == len(s) || s[at] == ' ' && s[at - 1] != ' ' do return at
		}
	}
}

// True when the text is another one now.
field_key :: proc(f: ^Field, k: Key_Press) -> (changed: bool) {
	f.typed_at = ui.now
	by_word := k.alt || k.command && ODIN_OS != .Darwin
	to_edge := k.command && ODIN_OS == .Darwin
	move :: proc(f: ^Field, to: int, extends: bool) { f.caret = to; if !extends do f.anchor = to }
	#partial switch k.key {
	case .Left:
		if f.caret != f.anchor && !k.shift do move(f, min(f.caret, f.anchor), false)
		else do move(f, to_edge ? 0 : field_step(f, -1, by_word), k.shift)
	case .Right:
		if f.caret != f.anchor && !k.shift do move(f, max(f.caret, f.anchor), false)
		else do move(f, to_edge ? len(f.text) : field_step(f, 1, by_word), k.shift)
	case .Home: move(f, 0, k.shift)
	case .End: move(f, len(f.text), k.shift)
	case .Backspace, .Delete:
		if field_cut(f) do return true
		f.anchor = to_edge && k.key == .Backspace ? 0 : field_step(f, k.key == .Backspace ? -1 : 1, by_word)
		return field_cut(f)
	case .Letter:
		if !k.command do return false
		switch k.letter {
		case 'a': f.anchor, f.caret = 0, len(f.text)
		case 'c', 'x':
			a, b := min(f.caret, f.anchor), max(f.caret, f.anchor)
			if a == b do return false
			copy_text(field_text(f)[a:b])
			if k.letter == 'x' do return field_cut(f)
		case 'v':
			raw := sdl.GetClipboardText()
			if raw == nil do return false
			defer sdl.free(rawptr(raw))
			before := len(f.text)
			field_type(f, string(cstring(raw)))
			return len(f.text) != before
		}
	}
	ui.again = true
	return false
}

copy_text :: proc(text: string) { sdl.SetClipboardText(strings.clone_to_cstring(text, context.temp_allocator)) }
