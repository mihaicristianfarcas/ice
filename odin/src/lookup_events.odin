package ice

import "core:strings"

// What Windows writes down when a program has looked up a name through it: event 3008 of the provider
// Microsoft-Windows-DNS-Client. The program that asked is the one that wrote it. A program that brings its own way to look up
// names, over HTTPS for example, isn't in there.
//
//   the name            UTF-16 with a zero at its end
//   the kind of record  4 bytes
//   options             8 bytes
//   how it went         4 bytes, 0: fine
//   the answers         UTF-16 again: "type:  5 www.example.net;::ffff:198.51.100.7;2001:db8::7;"

LOOKUP_EVENT_MAX :: 64 * 1024
LOOKUP_ANSWERS_MAX :: 64
// The event doesn't say how long an answer is good for. It is only used to show a name beside an address.
LOOKUP_EVENT_TTL :: 3_600

// The answer in the same form as one from the network. Everything is in the temp allocator, except for what `bytes` holds.
lookup_event_read :: proc(bytes: []u8) -> (q: Name_Question, ok: bool) {
	if len(bytes) > LOOKUP_EVENT_MAX do return
	name, rest := lookup_event_text(bytes) or_return
	if name == "" || len(name) > 253 || len(rest) < 16 do return
	status := u32(rest[12]) | u32(rest[13]) << 8 | u32(rest[14]) << 16 | u32(rest[15]) << 24
	if status != 0 do return
	results, _ := lookup_event_text(rest[16:]) or_return
	answers := make([dynamic]Name_Answer, context.temp_allocator)
	for part in strings.split_iterator(&results, ";") {
		if len(answers) >= LOOKUP_ANSWERS_MAX do break
		text := strings.trim_space(part)
		if strings.has_prefix(text, "type:") {
			fields := strings.fields(text[len("type:"):], context.temp_allocator)
			if len(fields) == 2 && fields[0] == "5" do append(&answers, Name_Answer{name, "CNAME", fields[1], LOOKUP_EVENT_TTL})
			continue
		}
		a := address_parse(text) or_continue
		append(&answers, Name_Answer{name, a.is_v6 ? "AAAA" : "A", text, LOOKUP_EVENT_TTL})
	}
	kind := u32(rest[0]) | u32(rest[1]) << 8 | u32(rest[2]) << 16 | u32(rest[3]) << 24
	return {is_response = true, name = strings.to_lower(strings.trim_suffix(name, "."), context.temp_allocator), kind = kind == 28 ? "AAAA" : "A", answers = answers[:]}, len(answers) > 0
}

@(private = "file")
lookup_event_text :: proc(bytes: []u8) -> (text: string, rest: []u8, ok: bool) {
	for i := 0; i + 1 < len(bytes); i += 2 {
		if bytes[i] != 0 || bytes[i + 1] != 0 do continue
		return text_of_utf16(bytes[:i]), bytes[i + 2:], true
	}
	return
}
