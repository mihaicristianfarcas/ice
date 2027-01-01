package ice

import "core:crypto/hash"
import "core:encoding/endian"
import "core:encoding/hex"
import "core:fmt"
import "core:slice"
import "core:strings"

// The greeting that begins an encrypted connection (a TLS ClientHello). It is sent in the open, and says which name is asked
// for, what will be spoken inside, and which kind of program is asking.

HELLO_MAX :: 64 * 1024 // far more than any real one. What is longer is read up to here
@(private = "file")
PROTOCOLS_MAX :: 32

// Whether this begins an encrypted connection.
tls_looks_like_hello :: proc(b: []u8) -> bool { return len(b) >= 6 && b[0] == 22 && b[1] == 3 && b[5] == 1 }

// Reads the greeting at the start of what an app sent over TCP. It can be cut into several records. The caller owns what comes
// back (`wire_free` and `free`). `wants_more`: it began like one, and isn't whole yet.
// `as_far_as_it_goes`: don't wait for the rest. What comes after the cut is missing then, often the name, and there's no `ja4`.
tls_hello_parse :: proc(bytes: []u8, as_far_as_it_goes := false) -> (hello: ^Hello, wants_more: bool) {
	message := make([dynamic]u8, context.temp_allocator)
	for rest := bytes; len(message) < HELLO_MAX; {
		if len(rest) > 0 && rest[0] != 22 || len(rest) > 1 && rest[1] != 3 do return
		size := len(rest) < 5 ? 0 : int(endian.unchecked_get_u16be(rest[3:]))
		append(&message, ..rest[min(5, len(rest)):min(5 + size, len(rest))])
		if len(message) > 0 && message[0] != 1 do return
		if len(message) >= 4 {
			length := 4 + hello_length(message[:])
			if len(message) >= length do return tls_hello_read(message[:length], false), false
		}
		if len(rest) < 5 + size || len(rest) < 5 {
			// The greeting goes on in what isn't here yet.
			if !as_far_as_it_goes do return nil, true
			break
		}
		if size == 0 do return // nobody sends a record with nothing in it
		rest = rest[5 + size:]
	}
	return len(message) == 0 ? nil : tls_hello_read(message[:], true), false
}

@(private = "file")
hello_length :: proc(message: []u8) -> int { return int(message[1]) << 16 | int(message[2]) << 8 | int(message[3]) }

// The message alone, as QUIC carries it. nil for one that isn't a greeting, or contradicts itself.
tls_hello_read :: proc(message: []u8, is_cut: bool) -> ^Hello {
	Reader :: struct { rest: []u8, is_over: bool }
	// What has a length in front of it. An empty one when it isn't all there.
	take :: proc(r: ^Reader, count: int) -> []u8 {
		if count > len(r.rest) || r.is_over {
			r.rest, r.is_over = nil, true
			return nil
		}
		defer r.rest = r.rest[count:]
		return r.rest[:count]
	}
	take_u8 :: proc(r: ^Reader) -> int {
		b := take(r, 1)
		return len(b) == 1 ? int(b[0]) : 0
	}
	take_u16 :: proc(r: ^Reader) -> int {
		b := take(r, 2)
		return len(b) == 2 ? int(endian.unchecked_get_u16be(b)) : 0
	}
	// Some clients mix in meaningless numbers, so that nobody gets used to the others (RFC 8701).
	is_filler :: proc(n: int) -> bool { return n & 0x0f0f == 0x0a0a && n >> 8 == n & 0xff }

	if len(message) == 0 || message[0] != 1 do return nil
	r := Reader{rest = message[min(4, len(message)):]}
	version := take_u16(&r)
	take(&r, 32)
	take(&r, take_u8(&r)) // session
	ciphers := make([dynamic]u16, context.temp_allocator)
	suites := Reader{rest = take(&r, take_u16(&r))}
	if !is_cut && (r.is_over || len(suites.rest) < 2 || len(suites.rest) % 2 != 0) do return nil
	for len(suites.rest) >= 2 do if n := take_u16(&suites); !is_filler(n) do append(&ciphers, u16(n))
	take(&r, take_u8(&r)) // compression
	if !is_cut && r.is_over do return nil

	h := new(Hello)
	has_name: bool
	kinds := make([dynamic]u16, context.temp_allocator)
	protocols := make([dynamic]string)
	size := take_u16(&r)
	r.rest = r.rest[:min(size, len(r.rest))]
	for len(r.rest) >= 4 {
		kind := take_u16(&r)
		inside := Reader{rest = take(&r, take_u16(&r))}
		if r.is_over do break
		if !is_filler(kind) do append(&kinds, u16(kind))
		switch kind {
		case 0: // the name
			list := take_u16(&inside)
			inside.rest = inside.rest[:min(list, len(inside.rest))]
			for len(inside.rest) >= 3 && !has_name {
				what := take_u8(&inside)
				name := take(&inside, take_u16(&inside))
				if what != 0 || inside.is_over do continue
				h.name, has_name = host_name(name), true
			}
		case 16: // what will be spoken inside (ALPN)
			list := take_u16(&inside)
			inside.rest = inside.rest[:min(list, len(inside.rest))]
			for len(inside.rest) > 0 && len(protocols) < PROTOCOLS_MAX {
				p := take(&inside, take_u8(&inside))
				if inside.is_over do break
				append(&protocols, valid_text(p))
			}
		case 43: // the versions it knows
			inside.rest = take(&inside, take_u8(&inside))
			for len(inside.rest) >= 2 do if n := take_u16(&inside); !is_filler(n) do version = max(version, n)
		}
	}
	h.ciphers = len(ciphers)
	switch version {
	case 0x0301 ..= 0x0304: h.version = fmt.aprintf("TLS 1.%d", version - 0x0301)
	case 0: // it was cut off before that
	case: h.version = fmt.aprintf("TLS 0x%04x", version)
	}
	shrink(&protocols)
	h.protocols = protocols[:]
	if !is_cut do h.ja4 = ja4(version, has_name, ciphers[:], kinds[:], h.protocols)
	return h
}

// What kind of program it is, by the way it greets, after github.com/FoxIO-LLC/ja4. Like the first Ice it leaves out the
// signature algorithms, so the last part isn’t the one in public lists. Sorts both lists.
@(private = "file")
ja4 :: proc(version: int, has_name: bool, ciphers, kinds: []u16, protocols: []string) -> string {
	list :: proc(numbers: []u16) -> string {
		if len(numbers) == 0 do return "000000000000"
		slice.sort(numbers)
		text := strings.builder_make(context.temp_allocator)
		for n, i in numbers do fmt.sbprintf(&text, i == 0 ? "%04x" : ",%04x", n)
		digest: [32]u8
		hash.hash_bytes_to_buffer(.SHA256, text.buf[:], digest[:])
		return string(hex.encode(digest[:6], context.temp_allocator))
	}
	letter :: proc(c: u8) -> u8 {
		switch c {
		case '0' ..= '9', 'A' ..= 'Z', 'a' ..= 'z': return c
		}
		return '9'
	}
	number := version >= 0x0301 && version <= 0x0304 ? 10 + version - 0x0301 : 0
	inside := [2]u8{'0', '0'}
	if len(protocols) > 0 && protocols[0] != "" do inside = {letter(protocols[0][0]), letter(protocols[0][len(protocols[0]) - 1])}
	// The name and what is spoken inside change with where a program goes, so they only count.
	others := make([dynamic]u16, context.temp_allocator)
	for k in kinds do if k != 0 && k != 16 do append(&others, k)
	return fmt.aprintf("t%02d%s%02d%02d%s_%s_%s", number, has_name ? "d" : "i", min(99, len(ciphers)), min(99, len(kinds)), string(inside[:]), list(ciphers), list(others[:]))
}

// The name in a greeting, when it's in this part of it. ok: it is a greeting.
parse_greeting :: proc(b: []u8, allocator := context.temp_allocator) -> (host: string, ok: bool) {
	if !tls_looks_like_hello(b) do return
	context.allocator = context.temp_allocator
	h, _ := tls_hello_parse(b, true)
	if h == nil do return "", true
	return allocator == context.temp_allocator ? h.name : strings.clone(h.name, allocator), true
}

// Names come from strangers. What can't be part of one is not one: then this is "".
host_name :: proc(name: []u8, allocator := context.allocator) -> string {
	if len(name) == 0 || len(name) > 253 do return ""
	text := make([]u8, len(name), allocator)
	for c, i in name {
		switch c {
		case 'A' ..= 'Z': text[i] = c + 32
		case 'a' ..= 'z', '0' ..= '9', '-', '_', '.': text[i] = c
		case:
			delete(text, allocator)
			return ""
		}
	}
	return string(text)
}
