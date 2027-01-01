package ice

import "core:encoding/endian"
import "core:fmt"
import "core:strings"

// Lookups (DNS), as they pass by.

@(private = "file")
DNS_QUESTIONS_MAX :: 16 // real messages ask one
@(private = "file")
DNS_ANSWERS_MAX :: 32 // the others are left out
@(private = "file")
DNS_JUMPS_MAX :: 16
@(private = "file")
DNS_NAME_MAX :: 255

// The caller owns what comes back (`wire_free` and `free`). nil for something else. Only the first question is told.
// `is_tcp`: its length is in front of it, and all of it has to be here.
dns_parse :: proc(bytes: []u8, is_tcp := false) -> ^Name_Question {
	b := bytes
	if is_tcp {
		if len(b) < 2 do return nil
		size := int(endian.unchecked_get_u16be(b))
		if len(b) < 2 + size do return nil
		b = b[2:2 + size]
	}
	if len(b) < 12 do return nil
	questions, answers := int(endian.unchecked_get_u16be(b[4:])), int(endian.unchecked_get_u16be(b[6:]))
	if questions < 1 || questions > DNS_QUESTIONS_MAX do return nil
	at := 12
	name: string
	kind: u16
	for i in 0 ..< questions {
		asked, next, ok := dns_name(b, at)
		if !ok || next + 4 > len(b) do return nil
		if i == 0 do name, kind = asked, endian.unchecked_get_u16be(b[next:])
		at = next + 4
	}
	q := new(Name_Question)
	q.id, q.is_response = endian.unchecked_get_u16be(b), b[2] & 0x80 != 0
	q.name, q.kind = strings.clone(name), dns_kind(kind)
	if !q.is_response do return q
	found := make([dynamic]Name_Answer)
	for _ in 0 ..< min(answers, DNS_ANSWERS_MAX) {
		about, next, ok := dns_name(b, at)
		if !ok || next + 10 > len(b) do break
		what, ttl, size := endian.unchecked_get_u16be(b[next:]), endian.unchecked_get_u32be(b[next + 4:]), int(endian.unchecked_get_u16be(b[next + 8:]))
		at = next + 10
		if at + size > len(b) do break
		append(&found, Name_Answer{strings.clone(about), dns_kind(what), dns_value(b, what, at, size), ttl})
		at += size
	}
	shrink(&found)
	q.answers = found[:]
	return q
}

@(private = "file")
dns_kind :: proc(n: u16) -> string {
	name: string
	switch n {
	case 1: name = "A"
	case 2: name = "NS"
	case 5: name = "CNAME"
	case 12: name = "PTR"
	case 15: name = "MX"
	case 16: name = "TXT"
	case 28: name = "AAAA"
	case 33: name = "SRV"
	case 64: name = "SVCB"
	case 65: name = "HTTPS"
	case: return fmt.aprintf("TYPE%d", n)
	}
	return strings.clone(name)
}

// In the temporary allocator. A part of a name can be somewhere else in the message, but a name ends after a few such jumps,
// so one that leads back to itself isn't one.
@(private = "file")
dns_name :: proc(b: []u8, start: int) -> (name: string, next: int, ok: bool) {
	text := make([dynamic]u8, 0, 64, context.temp_allocator)
	jumps: int
	for at := start; at < len(b); {
		n := int(b[at])
		switch {
		case n == 0:
			if jumps == 0 do next = at + 1
			return valid_text(text[:], context.temp_allocator), next, true
		case n >= 0xc0:
			if at + 1 >= len(b) || jumps == DNS_JUMPS_MAX do return
			if jumps == 0 do next = at + 2
			jumps += 1
			at = (n & 0x3f) << 8 | int(b[at + 1])
		case n > 63 || at + 1 + n > len(b) || len(text) + n >= DNS_NAME_MAX: return
		case:
			if len(text) > 0 do append(&text, '.')
			append(&text, ..b[at + 1:][:n])
			at += 1 + n
		}
	}
	return
}

@(private = "file")
dns_address :: proc(b: []u8) -> string {
	if len(b) == 4 do return address_text(address_v4(b[0], b[1], b[2], b[3]))
	a: [16]u8
	copy(a[:], b)
	return address_text(address_v6(a))
}

// What an answer says, in words.
@(private = "file")
dns_value :: proc(b: []u8, kind: u16, at, size: int) -> string {
	data := b[at:at + size]
	switch {
	case kind == 1 && size == 4, kind == 28 && size == 16: return strings.clone(dns_address(data))
	case kind == 5, kind == 2, kind == 12:
		name, _, ok := dns_name(b, at)
		return strings.clone(ok ? name : "<name>")
	case kind == 16 && size > 0:
		text := make([dynamic]u8, context.temp_allocator)
		for len(data) > 0 && 1 + int(data[0]) <= len(data) {
			if len(text) > 0 do append(&text, ' ')
			append(&text, ..data[1:][:data[0]])
			data = data[1 + int(data[0]):]
		}
		return valid_text(text[:])
	case (kind == 64 || kind == 65) && size >= 3: if text, ok := dns_service(data); ok do return text
	}
	return fmt.aprintf("%d bytes", size)
}

// "priority=1 target=. alpn=h3,h2 ipv4hint=192.0.2.1", for SVCB and HTTPS (RFC 9460).
@(private = "file")
dns_service :: proc(data: []u8) -> (text: string, ok: bool) {
	// A space or a comma in a name would look like the next part of the list.
	put :: proc(to: ^strings.Builder, name: []u8) {
		for c in name do strings.write_byte(to, c > ' ' && c < 0x7f && c != ',' ? c : '?')
	}
	out := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&out, "priority=%d target=", endian.unchecked_get_u16be(data))
	rest := data[2:]
	is_first := true
	for len(rest) > 0 {
		n := int(rest[0])
		rest = rest[1:]
		if n == 0 do break
		if n > 63 || n > len(rest) do return
		if !is_first do strings.write_byte(&out, '.')
		put(&out, rest[:n])
		rest, is_first = rest[n:], false
	}
	if is_first do strings.write_byte(&out, '.')
	inside, v4, v6 := strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator)
	for len(rest) >= 4 {
		key, size := endian.unchecked_get_u16be(rest), int(endian.unchecked_get_u16be(rest[2:]))
		if 4 + size > len(rest) do break
		value := rest[4:][:size]
		rest = rest[4 + size:]
		switch key {
		case 1:
			for len(value) > 0 && value[0] > 0 && 1 + int(value[0]) <= len(value) {
				if strings.builder_len(inside) > 0 do strings.write_byte(&inside, ',')
				put(&inside, value[1:][:value[0]])
				value = value[1 + int(value[0]):]
			}
		case 4, 6:
			list, step := key == 4 ? &v4 : &v6, key == 4 ? 4 : 16
			for size % step == 0 && len(value) > 0 {
				if strings.builder_len(list^) > 0 do strings.write_byte(list, ',')
				strings.write_string(list, dns_address(value[:step]))
				value = value[step:]
			}
		}
	}
	for part in ([]struct { name: string, text: ^strings.Builder }{{" alpn=", &inside}, {" ipv4hint=", &v4}, {" ipv6hint=", &v6}}) {
		if strings.builder_len(part.text^) == 0 do continue
		strings.write_string(&out, part.name)
		strings.write_string(&out, strings.to_string(part.text^))
	}
	return strings.clone(strings.to_string(out)), true
}

// The addresses an answer leads to: its own, or the ones a service gives as a hint.
dns_addresses :: proc(a: Name_Answer, to: ^[dynamic]Address) {
	switch a.kind {
	case "A", "AAAA": if address, ok := address_parse(a.value); ok do append(to, address)
	case "SVCB", "HTTPS":
		rest := a.value
		for word in strings.split_iterator(&rest, " ") {
			if !strings.has_prefix(word, "ipv4hint=") && !strings.has_prefix(word, "ipv6hint=") do continue
			list := word[len("ipv4hint="):]
			for text in strings.split_iterator(&list, ",") do if address, ok := address_parse(text); ok do append(to, address)
		}
	}
}

// The other name an answer sends on to, "" when it doesn't.
dns_alias :: proc(a: Name_Answer) -> string {
	if a.kind == "CNAME" do return a.value
	if a.kind != "SVCB" && a.kind != "HTTPS" || !strings.has_prefix(a.value, "priority=0 target=") do return ""
	rest := a.value[len("priority=0 target="):]
	name, _ := strings.split_iterator(&rest, " ")
	return name == "." ? "" : name
}
