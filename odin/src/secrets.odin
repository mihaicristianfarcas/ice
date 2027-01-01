package ice

import "core:fmt"
import "core:strings"
import "core:unicode/utf8"

// Passwords and keys: finding the ones that leave, and taking them out of what is shown to somebody. Only kinds with a form
// of their own are found, because a guess would cry wolf. Each text is gone through once, whatever is in it.

Secret_Kind :: enum u8 { Authorization, Private_Key, AWS, GitHub, Stripe, Assistant, Google, Slack, Web_Token }
Secret_Kinds :: bit_set[Secret_Kind; u16]

@(rodata)
SECRET_NAMES := [Secret_Kind]string{
	.Authorization = "Cleartext Authorization Header",
	.Private_Key   = "Private Key Material",
	.AWS           = "AWS Access Key ID",
	.GitHub        = "GitHub Token",
	.Stripe        = "Stripe Live Secret Key",
	.Assistant     = "Anthropic / OpenAI API Key",
	.Google        = "Google API Key",
	.Slack         = "Slack Token",
	.Web_Token     = "Cleartext JWT",
}

SECRET_BODY_MAX :: 32_768
SECRET_CHUNK_MAX :: 8_192

// The texts live until the end of the call from outside. `preview` never has the whole secret in it.
Secret :: struct { kind: Secret_Kind, preview, place: string }

// What one request gives away. `known` are the kinds that were found on this connection before: each is told once.
secrets_in_exchange :: proc(x: ^Exchange, known: Secret_Kinds) -> []Secret {
	found := make([dynamic]Secret, context.temp_allocator)
	seen := known
	is_open := !x.is_decrypted
	if is_open do for h in x.request_headers do if strings.equal_fold(h.name, "authorization") && h.value != "" && .Authorization not_in seen {
		seen += {.Authorization}
		append(&found, Secret{.Authorization, secret_preview(h.value), fmt.tprintf("%s %s header", x.method, x.path)})
	}
	for h in x.request_headers do secrets_in_text(h.value, is_open, &seen, &found, "header ", h.name)
	if body, is_text := text_of(x.request_body, SECRET_BODY_MAX); is_text {
		secrets_in_text(body, is_open, &seen, &found, x.method, " ", x.path, " body")
	}
	return found[:]
}

// For a connection whose requests nobody could take apart.
secrets_in_chunk :: proc(c: ^Chunk, known: Secret_Kinds) -> []Secret {
	found := make([dynamic]Secret, context.temp_allocator)
	seen := known
	if !c.is_outbound do return nil
	if text, is_text := text_of(c.bytes, SECRET_CHUNK_MAX); is_text do secrets_in_text(text, !c.is_decrypted, &seen, &found, "outbound payload")
	return found[:]
}

@(private = "file")
secrets_in_text :: proc(text: string, is_open: bool, seen: ^Secret_Kinds, found: ^[dynamic]Secret, place: ..string) {
	if len(text) < 12 do return
	scan := Secret_Scan{text = text}
	for {
		kind, start, end, ok := secret_next(&scan)
		if !ok do return
		// A token inside an encrypted connection is how the web works.
		if kind in seen || kind == .Web_Token && !is_open do continue
		seen^ += {kind}
		append(found, Secret{kind, secret_preview(text[start:end]), strings.concatenate(place, context.temp_allocator)})
	}
}

// Not ok for what isn't text. The cut may go through the middle of a letter, which mustn't hide the rest.
@(private = "file")
text_of :: proc(bytes: []u8, longest: int) -> (text: string, ok: bool) {
	if len(bytes) == 0 do return
	start := string(bytes[:min(len(bytes), longest)])
	for cut in 0 ..< (len(start) < len(bytes) ? 4 : 1) {
		if cut <= len(start) && utf8.valid_string(start[:len(start) - cut]) do return start[:len(start) - cut], true
	}
	return
}

// Enough to recognize it, not enough to use it.
secret_preview :: proc(secret: string) -> string {
	s := strings.trim_space(secret)
	if strings.has_prefix(s, "-----BEGIN") do return strings.concatenate({s[:min(len(s), 28)], "…"}, context.temp_allocator)
	n := strings.rune_count(s)
	if n <= 10 do return HIDDEN
	return strings.concatenate({strings.cut(s, 0, 5), "••••", strings.cut(s, n - 4, 4)}, context.temp_allocator)
}

// ── Finding them ──

@(private = "file")
Secret_Scan :: struct {
	text:     string,
	at:       int,
	run_from, run_to: int, // the last stretch of letters that was measured, so that no text is measured again and again
}

@(private = "file")
is_word :: proc(c: u8) -> bool {
	switch c { case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '_': return true }
	return false
}

@(private = "file")
Letters :: enum { Plain, Low_Line, Dash, Both }

@(private = "file")
is_letter :: proc(c: u8, l: Letters) -> bool {
	switch c {
	case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9': return true
	case '_': return l == .Low_Line || l == .Both
	case '-': return l == .Dash || l == .Both
	}
	return false
}

@(private = "file")
is_edge :: proc(s: string, at: int) -> bool {
	return (at > 0 && is_word(s[at - 1])) != (at < len(s) && is_word(s[at]))
}

// Where `n` or more of such letters end, at the edge of a word. -1: they don't.
@(private = "file")
letters_end :: proc(s: string, at, least: int, most := max(int), l := Letters.Plain) -> int {
	end := at
	for end < len(s) && end - at < most && is_letter(s[end], l) do end += 1
	for ; end - at >= least; end -= 1 do if is_edge(s, end) do return end
	return -1
}

@(private = "file")
secret_next :: proc(scan: ^Secret_Scan) -> (kind: Secret_Kind, start, end: int, ok: bool) {
	s := scan.text
	for scan.at < len(s) {
		at := scan.at
		scan.at += 1
		rest := s[at:]
		end = -1
		switch s[at] {
		case '-':
			if !strings.has_prefix(rest, "-----BEGIN ") do continue
			after := rest[len("-----BEGIN "):]
			for name in ([?]string{"RSA ", "EC ", "OPENSSH ", "DSA ", "ENCRYPTED "}) do if strings.has_prefix(after, name) { after = after[len(name):]; break }
			if !strings.has_prefix(after, "PRIVATE KEY-----") do continue
			kind, end = .Private_Key, len(s) - len(after) + len("PRIVATE KEY-----")
		case 'A', 'g', 's', 'x', 'e':
			if !is_edge(s, at) do continue
			switch {
			case strings.has_prefix(rest, "AKIA"):
				kind, end = .AWS, letters_end(s, at + 4, 16, 16)
				if end > 0 do for c in transmute([]u8)s[at + 4:end] do if c >= 'a' && c <= 'z' do end = -1
			case strings.has_prefix(rest, "AIza"): kind, end = .Google, letters_end(s, at + 4, 35, 35, .Both)
			case strings.has_prefix(rest, "ghp_"), strings.has_prefix(rest, "gho_"): kind, end = .GitHub, letters_end(s, at + 4, 36, 36)
			case strings.has_prefix(rest, "github_pat_"): kind, end = .GitHub, letters_end(s, at + 11, 22, l = .Low_Line)
			case strings.has_prefix(rest, "sk_live_"): kind, end = .Stripe, letters_end(s, at + 8, 24)
			case strings.has_prefix(rest, "sk-ant-"): kind, end = .Assistant, letters_end(s, at + 7, 20, l = .Both)
			case strings.has_prefix(rest, "sk-proj-"): kind, end = .Assistant, letters_end(s, at + 8, 20, l = .Both)
			case strings.has_prefix(rest, "xox") && len(rest) > 5 && rest[4] == '-' && strings.index_byte("baprs", rest[3]) >= 0:
				kind, end = .Slack, letters_end(s, at + 5, 10, l = .Dash)
			case strings.has_prefix(rest, "eyJ"): kind, end = .Web_Token, web_token_end(scan, at)
			}
		}
		if end < 0 do continue
		scan.at = end
		return kind, at, end, true
	}
	return
}

// Three parts with dots between them, and the first two begin with the letters that a { becomes.
@(private = "file")
web_token_end :: proc(scan: ^Secret_Scan, at: int) -> int {
	s := scan.text
	part :: proc(scan: ^Secret_Scan, from: int) -> int {
		if from < scan.run_from || from > scan.run_to {
			scan.run_from, scan.run_to = from, from
			for scan.run_to < len(scan.text) && is_letter(scan.text[scan.run_to], .Both) do scan.run_to += 1
		}
		return scan.run_to
	}
	first := part(scan, at + 3)
	if first - at - 3 < 10 || !strings.has_prefix(s[first:], ".eyJ") do return -1
	second := part(scan, first + 4)
	if second - first - 4 < 10 || second >= len(s) || s[second] != '.' do return -1
	third := part(scan, second + 1)
	for ; third - second - 1 >= 10; third -= 1 do if is_edge(s, third) do return third
	return -1
}

// ── Hiding them ──

HIDDEN :: "••••••"

@(private = "file")
SECRET_WORDS := [?]string{"password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "api-key", "authorization", "cookie", "sessionid", "session_id", "session-id", "credential", "signature"}

// Whether a field or a header with this name holds something nobody should read.
is_secret_name :: proc(name: string) -> bool {
	for word in SECRET_WORDS {
		for at in 0 ..= len(name) - len(word) do if strings.equal_fold(name[at:][:len(word)], word) do return true
	}
	return false
}

// The text without what looks like a key, a password or a token. Known kinds only: something nobody has named, in a form
// nobody knows, is still in it. For whatever leaves Ice: to an agent, or into a file.
secrets_hide :: proc(text: string, allocator := context.temp_allocator) -> string {
	hidden := make([dynamic][2]int, context.temp_allocator) // from, to, in order

	scan := Secret_Scan{text = text}
	for {
		_, start, end, ok := secret_next(&scan)
		if !ok do break
		append(&hidden, [2]int{start, end})
	}
	known := len(hidden)
	for i := 0; i < len(text); i += 1 {
		from, to := -1, -1
		switch text[i] {
		case ':', '=':
			if strings.has_prefix(text[i:], "://") { from, to = login_in(text, i + 3); break }
			if name_is_secret_before(text, i) do from, to = value_after(text, i + 1)
		case 'B', 'b', 'D', 'd':
			if !is_edge(text, i) do break
			if start, end, is_scheme := credential_at(text, i); is_scheme do from, to = start, end
		}
		if from < 0 || to <= from do continue
		append(&hidden, [2]int{from, to})
		i = to - 1
	}
	if len(hidden) == 0 do return strings.clone(text, allocator)

	b := strings.builder_make(allocator)
	at, k, v := 0, 0, known
	for k < known || v < len(hidden) {
		next: [2]int
		if v >= len(hidden) || k < known && hidden[k][0] <= hidden[v][0] { next = hidden[k]; k += 1 }
		else { next = hidden[v]; v += 1 }
		if next[0] >= at {
			strings.write_string(&b, text[at:next[0]])
			strings.write_string(&b, HIDDEN)
		}
		at = max(at, next[1])
	}
	strings.write_string(&b, text[at:])
	return strings.to_string(b)
}

secrets_hide_header :: proc(h: Header, allocator := context.temp_allocator) -> string {
	return is_secret_name(h.name) ? strings.clone(HIDDEN, allocator) : secrets_hide(h.value, allocator)
}

@(private = "file")
skip_spaces :: proc(s: string, at: int) -> int {
	at := at
	for n := 0; n < 4 && at < len(s) && (s[at] == ' ' || s[at] >= '\t' && s[at] <= '\r'); n += 1 do at += 1
	return at
}

// "password": or api_key=
@(private = "file")
name_is_secret_before :: proc(s: string, at: int) -> bool {
	end := at
	for n := 0; n < 4 && end > 0 && (s[end - 1] == ' ' || s[end - 1] >= '\t' && s[end - 1] <= '\r'); n += 1 do end -= 1
	if end > 0 && s[end - 1] == '"' do end -= 1
	start := end
	for start > 0 && end - start < 100 && (is_word(s[start - 1]) || s[start - 1] == '-') do start -= 1
	return is_secret_name(s[start:end])
}

@(private = "file")
value_after :: proc(s: string, at: int) -> (from, to: int) {
	from = skip_spaces(s, at)
	if from >= len(s) do return -1, -1
	to = from
	if s[from] == '"' {
		for to += 1; to < len(s) && s[to] != '"' && s[to] != '\n'; to += 1 do if s[to] == '\\' do to += 1
		to = min(to, len(s))
		if to < len(s) && s[to] == '"' do to += 1
		return
	}
	// "Authorization: Bearer abc": the word in front isn't the secret, what comes after it is.
	if _, end, is_scheme := credential_at(s, from); is_scheme do return from, end
	for to < len(s) && s[to] > ' ' && strings.index_byte("\"&,;}", s[to]) < 0 do to += 1
	return
}

// "Bearer abc…", "Basic abc…", "Digest abc…". From where the secret begins.
@(private = "file")
credential_at :: proc(s: string, at: int) -> (from, to: int, ok: bool) {
	for scheme in ([?]string{"bearer", "basic", "digest"}) {
		if len(s) - at <= len(scheme) || !strings.equal_fold(s[at:][:len(scheme)], scheme) do continue
		from = skip_spaces(s, at + len(scheme))
		if from == at + len(scheme) do return
		for to = from; to < len(s) && (is_letter(s[to], .Both) || strings.index_byte(".~+/=", s[to]) >= 0); do to += 1
		return from, to, to - from >= 8
	}
	return
}

// A name and a password in front of a host.
@(private = "file")
login_in :: proc(s: string, at: int) -> (from, to: int) {
	for end := at; end < len(s) && end - at <= 200; end += 1 do switch s[end] {
	case '@': return end > at ? at : -1, end
	case 0 ..= ' ', '/', '"': return -1, -1
	}
	return -1, -1
}

// How a program was started, for somebody who isn't meant to learn a password from it. What follows an option may be one, so
// only the names of the options stay, and words that a person could have typed.
secrets_hide_arguments :: proc(arguments: []string, allocator := context.temp_allocator) -> []string {
	shown := make([]string, len(arguments), allocator)
	is_value := false
	for a, i in arguments {
		is_option := i > 0 && strings.has_prefix(a, "-")
		equals := strings.index_byte(a, '=')
		switch {
		case i == 0: shown[i] = strings.clone(a, allocator)
		case strings.has_prefix(a, "--"): shown[i] = equals < 0 ? strings.clone(a, allocator) : strings.concatenate({a[:equals + 1], "…"}, allocator)
		// -pPassword is one word for some programs.
		case is_option: shown[i] = strings.rune_count(a) > 2 ? strings.concatenate({strings.cut(a, 0, 2), "…"}, allocator) : strings.clone(a, allocator)
		case: shown[i] = strings.clone(is_value || !is_plain(a) ? "…" : a, allocator)
		}
		is_value = is_option && equals < 0 && a != "--"
	}
	return shown
}

// A path, a file or a word, and nothing that looks made by a machine.
@(private = "file")
is_plain :: proc(word: string) -> bool {
	if len(word) > 200 do return false
	length, digits, letters := 0, 0, 0
	for i in 0 ..= len(word) {
		c := i < len(word) ? word[i] : ' '
		switch c {
		case '/', '.', '_', '-', '+', ' ', '~':
			if length >= 16 && digits > 0 && letters > 0 do return false
			length, digits, letters = 0, 0, 0
			continue
		case '0' ..= '9': digits += 1
		case 'a' ..= 'z', 'A' ..= 'Z', 0x80 ..= 0xff: letters += 1
		case: return false
		}
		length += 1
	}
	return true
}
