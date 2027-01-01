package ice

import "core:strings"

// Reads the first bytes an app sends on a TCP connection until they say where it goes: the server name in a TLS greeting, or
// the Host header of a plain request.
//
// They usually come in one piece, and that piece is read where it is. An app can also cut them into small ones, across
// writes or across TLS records. Looking at the first piece alone would let such a connection past a rule for its name.

OPENING_MAX :: 64 * 1024 // a greeting with post-quantum keys has about 1,800 bytes
OPENING_HEAD_MAX :: 16 * 1024 // of a plain request

Opening_Reader :: struct {
	seen: [dynamic]u8, // only when the first piece wasn't enough
}

// What the first bytes said. The hello and the host are the caller's (`opening_finding_free`).
Opening_Finding :: struct {
	hello:      ^Hello,
	host:       string, // the name the app asked for, "" when it said none
	is_request: bool, // a plain one
	start:      []u8, // the request as it was sent, as far as it was seen. Part of what was fed, or of the reader
}

opening_reader_free :: proc(r: ^Opening_Reader) {
	delete(r.seen)
	r.seen = {}
}

opening_finding_free :: proc(f: ^Opening_Finding) {
	hello_free(f.hello)
	delete(f.host)
	f^ = {}
}

// `offset` counts from the start of the connection. Bytes that were already seen may come again.
opening_reader_feed :: proc(r: ^Opening_Reader, readers: ^Filter_Readers, bytes: []u8, offset: int) -> (finding: Opening_Finding, wants_more: bool) {
	if offset > len(r.seen) do return // something in between was never shown
	if len(r.seen) == 0 {
		finding, wants_more = opening_read(readers, bytes)
		if wants_more do append(&r.seen, ..bytes[:min(len(bytes), OPENING_MAX)])
		return
	}
	fresh := bytes[min(len(r.seen) - offset, len(bytes)):]
	append(&r.seen, ..fresh[:min(len(fresh), OPENING_MAX - len(r.seen))])
	return opening_read(readers, r.seen[:])
}

@(private = "file")
opening_read :: proc(readers: ^Filter_Readers, b: []u8) -> (finding: Opening_Finding, wants_more: bool) {
	if len(b) == 0 do return {}, true
	if b[0] == 0x16 {
		if greeting_wants_more(b) do return {}, true
		finding.hello, _ = readers.hello(b)
		if finding.hello != nil do finding.host = opening_name(finding.hello.name)
		return
	}
	host, is_request, needs_more := readers.request(b)
	if needs_more && len(b) < OPENING_HEAD_MAX do return {}, true
	if !is_request do return
	return {host = opening_name(host), is_request = true, start = b}, false
}

@(private = "file")
opening_name :: proc(name: string) -> string { return name == "" ? "" : strings.to_lower(strings.trim_suffix(name, ".")) }

// Whether a ClientHello has begun and isn't whole. It walks over the records only, so that asking again for each of many
// small pieces costs next to nothing, and the greeting itself is taken apart once.
@(private = "file")
greeting_wants_more :: proc(b: []u8) -> bool {
	if len(b) >= 2 && b[1] != 3 do return false
	if len(b) < 6 do return true
	if b[5] != 1 do return false
	if len(b) >= OPENING_MAX do return false
	// The message can be spread over several records, each with a header of its own.
	head: [4]u8
	have, needed, at := 0, max(int), 0
	for at + 5 <= len(b) {
		if b[at] != 0x16 || b[at + 1] != 3 do return false
		start := at + 5
		length := int(b[at + 3]) << 8 | int(b[at + 4])
		end := min(start + length, len(b))
		for i := start; i < end && have + i - start < 4; i += 1 do head[have + i - start] = b[i]
		have += end - start
		if have >= 4 do needed = 4 + (int(head[1]) << 16 | int(head[2]) << 8 | int(head[3]))
		if have >= needed do return false
		at = start + length
	}
	// One that says it is longer than Ice reads is taken as it is.
	return needed == max(int) || needed < OPENING_MAX
}
