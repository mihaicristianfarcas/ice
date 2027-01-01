package ice

import "core:fmt"

// An address, compared as an address and never as text: ::ffff:10.0.0.1 and 10.0.0.1 are the same place.
Address :: struct {
	bytes: [16]u8, // IPv4 in the first four
	is_v6: bool,
}

address_v4 :: proc(a, b, c, d: u8) -> Address {
	r: Address
	r.bytes[0], r.bytes[1], r.bytes[2], r.bytes[3] = a, b, c, d
	return r
}

address_v6 :: proc(bytes: [16]u8) -> Address {
	bytes := bytes
	is_mapped := bytes[10] == 0xff && bytes[11] == 0xff
	for b in bytes[:10] do if b != 0 do is_mapped = false
	if is_mapped do return address_v4(bytes[12], bytes[13], bytes[14], bytes[15])
	return {bytes, true}
}

address_is_none :: proc(a: Address) -> bool { return a.bytes == {} }

address_is_loopback :: proc(a: Address) -> bool {
	if !a.is_v6 do return a.bytes[0] == 127
	one: [16]u8
	one[15] = 1
	return a.bytes == one
}

address_is_shared :: proc(a: Address) -> bool { // 100.64.0.0/10, which is Tailscale on most desks
	return !a.is_v6 && a.bytes[0] == 100 && a.bytes[1] & 0xc0 == 64
}

address_is_nearby :: proc(a: Address) -> bool {
	b := a.bytes
	if a.is_v6 do return b[0] & 0xfe == 0xfc || (b[0] == 0xfe && b[1] & 0xc0 == 0x80)
	return b[0] == 10 || (b[0] == 172 && b[1] & 0xf0 == 16) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
}

// Somewhere on the internet: not this computer, not its own network, not a private one over the internet, and no group.
address_is_outside :: proc(a: Address) -> bool {
	if !a.is_v6 && a.bytes[0] == 0 || address_is_none(a) do return false
	return !address_is_loopback(a) && !address_is_nearby(a) && !address_is_shared(a) && !address_is_multicast(a)
}

// To many at once. That isn't going anywhere.
address_is_multicast :: proc(a: Address) -> bool {
	if a.is_v6 do return a.bytes[0] == 0xff
	return a.bytes[0] >= 224
}

address_text :: proc(a: Address, allocator := context.temp_allocator) -> string {
	context.allocator = allocator
	b := a.bytes
	if !a.is_v6 do return fmt.aprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
	parts: [8]u16
	for &p, i in parts do p = u16(b[2 * i]) << 8 | u16(b[2 * i + 1])
	// The longest run of zeros is left out, when it is longer than one.
	best, best_len, at, length := -1, 1, -1, 0
	for p, i in parts {
		if p != 0 { length = 0; continue }
		if length == 0 do at = i
		length += 1
		if length > best_len do best, best_len = at, length
	}
	text: [64]u8
	n := 0
	put :: proc(text: []u8, n: ^int, s: string) { n^ += copy(text[n^:], s) }
	for i := 0; i < 8; i += 1 {
		if i == best {
			put(text[:], &n, "::")
			i += best_len - 1
			continue
		}
		if i > 0 && i != best + best_len || i > 0 && best < 0 do put(text[:], &n, ":")
		piece: [8]u8
		put(text[:], &n, fmt.bprintf(piece[:], "%x", parts[i]))
	}
	return fmt.aprintf("%s", string(text[:n]))
}

// Reads "1.2.3.4", "2001:db8::1" and "fe80::1%en0". Anything else is no address.
address_parse :: proc(text: string) -> (a: Address, ok: bool) {
	text := text
	for i in 0 ..< len(text) do if text[i] == '%' { text = text[:i]; break }
	if len(text) == 0 || len(text) > 45 do return
	has_colon := false
	for c in transmute([]u8)text do if c == ':' do has_colon = true
	if !has_colon do return address_parse_v4(text)

	head, tail: [8]u16
	heads, tails := 0, 0
	is_after := false
	i := 0
	if text[0] == ':' {
		if len(text) < 2 || text[1] != ':' do return
		is_after = true
		i = 2
	}
	for i < len(text) {
		value, digits := 0, 0
		start := i
		for i < len(text) && digits <= 4 {
			d := hex_digit(text[i])
			if d < 0 do break
			value = value * 16 + d
			digits += 1
			i += 1
		}
		if i < len(text) && text[i] == '.' {
			v4 := address_parse_v4(text[start:]) or_return
			hi, lo := u16(v4.bytes[0]) << 8 | u16(v4.bytes[1]), u16(v4.bytes[2]) << 8 | u16(v4.bytes[3])
			for v in ([2]u16{hi, lo}) {
				if heads + tails >= 8 do return {}, false
				if is_after { tail[tails] = v; tails += 1 } else { head[heads] = v; heads += 1 }
			}
			i = len(text)
			break
		}
		if digits == 0 || digits > 4 || heads + tails >= 8 do return
		if is_after { tail[tails] = u16(value); tails += 1 } else { head[heads] = u16(value); heads += 1 }
		if i == len(text) do break
		if text[i] != ':' do return
		i += 1
		if i < len(text) && text[i] == ':' {
			if is_after do return
			is_after = true
			i += 1
		} else if i == len(text) {
			return
		}
	}
	if is_after ? heads + tails > 7 : heads != 8 do return
	parts := head
	for k in 0 ..< tails do parts[8 - tails + k] = tail[k]
	bytes: [16]u8
	for p, k in parts do bytes[2 * k], bytes[2 * k + 1] = u8(p >> 8), u8(p)
	return address_v6(bytes), true
}

@(private = "file")
address_parse_v4 :: proc(text: string) -> (a: Address, ok: bool) {
	value, digits, part := 0, 0, 0
	for i in 0 ..= len(text) {
		if i == len(text) || text[i] == '.' {
			if digits == 0 || value > 255 || part > 3 do return {}, false
			a.bytes[part] = u8(value)
			part += 1
			value, digits = 0, 0
		} else if text[i] >= '0' && text[i] <= '9' && digits < 3 {
			value = value * 10 + int(text[i] - '0')
			digits += 1
		} else {
			return {}, false
		}
	}
	return a, part == 4
}

hex_digit :: proc(c: u8) -> int {
	switch c {
	case '0' ..= '9': return int(c - '0')
	case 'a' ..= 'f': return int(c - 'a') + 10
	case 'A' ..= 'F': return int(c - 'A') + 10
	}
	return -1
}
