package ice

import "core:slice"
import "core:strings"

// Pages and code that were squeezed onto one line.

@(private = "file")
OPEN_LOOK_MAX :: 256 // how many open tags are looked through for the one that closes

// HTML and XML: one tag per line, with short ones and their text together.
layout_markup :: proc(l: ^Layout, b: string, is_page: bool) {
	// Just past the ">" of the tag starting here. One inside quotes doesn't count.
	end_of_tag :: proc(b: string, start: int) -> int {
		quote: u8
		for i := start; i < len(b); i += 1 {
			c := b[i]
			switch {
			case quote != 0: if c == quote do quote = 0
			case c == '"' || c == '\'': quote = c
			case c == '>': return i + 1
			}
		}
		return len(b)
	}
	name_at :: proc(b: string, start: int) -> string {
		i := start
		for i < len(b) && b[i] > ' ' && b[i] != '>' && b[i] != '/' do i += 1
		return strings.to_lower(b[min(start, len(b)):i], context.temp_allocator)
	}
	find :: proc(b, mark: string, start: int) -> int {
		for i := start; i + len(mark) <= len(b); i += 1 do if b[i] == mark[0] && strings.equal_fold(b[i:i + len(mark)], mark) do return i
		return -1
	}
	l.kind = .Page
	start := len(l.text)
	open := make([dynamic]string, context.temp_allocator)
	start_line :: proc(l: ^Layout, start, depth: int) { if len(l.text) > start do layout_line(l, depth) }

	for at := 0; at < len(b); {
		after: u8 = at + 1 < len(b) ? b[at + 1] : 0
		if b[at] != '<' || !(after | 0x20 >= 'a' && after | 0x20 <= 'z' || after == '/' || after == '!' || after == '?') {
			end := at + 1
			for end < len(b) && b[end] != '<' do end += 1
			rest := b[at:end]
			for line in strings.split_iterator(&rest, "\n") do if text := strings.trim_space(line); text != "" {
				start_line(l, start, len(open))
				layout_put(l, text)
			}
			at = end
			continue
		}
		if after == '!' || after == '?' {
			is_text := strings.has_prefix(b[at:], "<![CDATA[")
			end: int
			if is_text || strings.has_prefix(b[at:], "<!--") {
				end = find(b, is_text ? "]]>" : "-->", at)
				end = end < 0 ? len(b) : end + 3
			} else {
				end = end_of_tag(b, at)
			}
			start_line(l, start, len(open))
			if is_text do layout_put(l, b[at:end])
			else do layout_name(l, b[at:end])
			at = end
			continue
		}
		end := end_of_tag(b, at)
		if after == '/' {
			// Pages leave tags open. Closing one closes everything still open inside it.
			name := name_at(b, at + 2)
			for i := len(open) - 1; i >= max(0, len(open) - OPEN_LOOK_MAX); i -= 1 do if open[i] == name {
				resize(&open, i)
				break
			}
			start_line(l, start, len(open))
			layout_name(l, b[at:end])
			at = end
			continue
		}
		tag := name_at(b, at + 1)
		if is_page && len(open) > 0 && open[len(open) - 1] == tag && slice.contains([]string{"li", "p", "tr", "td", "th", "option", "dt", "dd"}, tag) do pop(&open)
		start_line(l, start, len(open))
		layout_name(l, b[at:end])
		at = end
		if b[end - 2] == '/' do continue
		if is_page && slice.contains([]string{"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}, tag) do continue

		if is_page && slice.contains([]string{"script", "style", "pre", "textarea"}, tag) {
			close := find(b, strings.concatenate({"</", tag}, context.temp_allocator), at)
			if close < 0 do close = len(b)
			if inside := b[at:close]; strings.trim_space(inside) != "" {
				if tag == "script" || tag == "style" {
					laid := layout_make()
					if !layout_json(&laid, inside) {
						if has_long_lines(inside) || !strings.contains(inside, "\n") do layout_code(&laid, inside, tag == "style")
						else do layout_put(&laid, strings.trim_space(inside))
					}
					layout_inside(l, &laid, len(open) + 1)
				} else {
					layout_put(l, "\n")
					layout_put(l, strings.trim(inside, "\n"))
				}
				start_line(l, start, len(open))
			}
			last := end_of_tag(b, close)
			if last > close do layout_name(l, b[close:last])
			at = last
			continue
		}
		// Nothing but a few words inside: all on one line.
		close := at
		for close < len(b) && b[close] != '<' && b[close] != '\n' && close - at <= 90 do close += 1
		if close + 1 < len(b) && b[close] == '<' && b[close + 1] == '/' && name_at(b, close + 2) == tag {
			last := end_of_tag(b, close)
			layout_put(l, b[at:close])
			layout_name(l, b[close:last])
			at = last
			continue
		}
		append(&open, tag)
	}
}

// Scripts and styles: a new line after each statement, and one step in inside braces.
layout_code :: proc(l: ^Layout, b: string, is_style: bool) {
	Code :: struct { l: ^Layout, b: string, at, start: int }
	write :: proc(c: ^Code, end: int) {
		if end > c.start do layout_put(c.l, c.b[c.start:end])
		c.start = end
	}
	skip_space :: proc(c: ^Code) {
		for c.at < len(c.b) && c.b[c.at] <= ' ' do c.at += 1
		c.start = c.at
	}
	// Just past the quote that ends what starts here.
	end_of_quote :: proc(b: string, at: int, quote: u8) -> int {
		is_in_set := false
		braces := 0
		for i := at + 1; i < len(b); i += 1 {
			c := b[i]
			if c == '\\' {
				i += 1
				continue
			}
			if quote == '`' {
				if c == '{' && (braces > 0 || b[i - 1] == '$') do braces += 1
				if c == '}' && braces > 0 do braces -= 1
			} else if c == '\n' {
				return i
			}
			if quote == '/' {
				if c == '[' do is_in_set = true
				if c == ']' do is_in_set = false
			}
			if c == quote && !is_in_set && braces == 0 do return i + 1
		}
		return len(b)
	}
	l.kind = .Code
	c := Code{l = l, b = b}
	// How many round brackets are open inside each pair of braces: "for (;;)" stays on its line.
	round := make([dynamic]int, 1, context.temp_allocator)
	last: u8
	for c.at < len(b) {
		byte := b[c.at]
		after: u8 = c.at + 1 < len(b) ? b[c.at + 1] : 0
		depth := len(round) - 1
		switch {
		case byte == '"' || byte == '\'' || byte == '`': c.at = end_of_quote(b, c.at, byte)
		case byte == '/' && after == '*':
			c.at += 2
			for c.at < len(b) && !(b[c.at] == '/' && b[c.at - 1] == '*') do c.at += 1
			c.at = min(c.at + 1, len(b))
		case byte == '/' && after == '/' && !is_style: for c.at < len(b) && b[c.at] != '\n' do c.at += 1
		// A slash after one of these can't be a division, so it starts a pattern.
		case byte == '/' && !is_style && (last == 0 || strings.index_byte("(,=:[!&|?{};+", last) >= 0): c.at = end_of_quote(b, c.at, byte)
		case byte == '(' || byte == ')':
			round[depth] = max(0, round[depth] + (byte == '(' ? 1 : -1))
			c.at += 1
		case byte == '{':
			c.at += 1
			write(&c, c.at)
			skip_space(&c)
			if c.at < len(b) && b[c.at] == '}' {
				c.at += 1
			} else {
				append(&round, 0)
				layout_line(l, len(round) - 1)
			}
		case byte == '}':
			write(&c, c.at)
			if len(round) > 1 do pop(&round)
			layout_line(l, len(round) - 1)
			c.at += 1
			write(&c, c.at)
			skip_space(&c)
			rest := b[c.at:]
			goes_on := rest == "" || strings.index_byte(is_style ? ",;)" : ",;).]", rest[0]) >= 0
			for word in ([]string{"else", "catch", "finally", "while"}) do goes_on |= strings.has_prefix(rest, word)
			if !goes_on && rest[0] != '}' do layout_line(l, len(round) - 1)
			else if goes_on && rest != "" && rest[0] >= 'a' do layout_put(l, " ")
		case byte == ';' && round[depth] == 0 || byte == '\n':
			if byte != '\n' do c.at += 1
			write(&c, c.at)
			skip_space(&c)
			if c.at < len(b) && b[c.at] != '}' do layout_line(l, depth)
		case: c.at += 1
		}
		if byte > ' ' do last = byte
	}
	write(&c, len(b))
}
