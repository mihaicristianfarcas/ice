package ice

import "core:encoding/endian"
import "core:fmt"
import "core:strings"

// Wi-Fi as it is in the air: what the radio noted about a frame (radiotap), the frame's own header, and how a network
// describes itself.

Wifi_Type :: enum u8 { Management, Control, Data, Extension }

WIFI_TO_NETWORK :: 0x01
WIFI_FROM_NETWORK :: 0x02
WIFI_PROTECTED :: 0x40
WIFI_ORDER :: 0x80

WIFI_PROBE :: 4
WIFI_PROBE_ANSWER :: 5
WIFI_BEACON :: 8

Wifi_Layer :: struct {
	at:                          Packet_Part,
	addresses:                   [4]Mac,
	duration, sequence, service: u16,
	type:                        Wifi_Type,
	subtype, version, flags:     u8,
	address_count:               u8,
	has_sequence, has_service:   bool,
}

Wifi_Management :: struct {
	at:                   Packet_Part,
	elements:             Packet_Part, // see `wifi_elements`
	clock:                u64,
	interval, abilities:  u16,
	is_from_network:      bool, // only then the three above mean something
}

// Each field starts at a multiple of `align`, and the fields before it say where that is.
@(private = "file", rodata)
RADIO_FIELDS := [28]struct { align, size: u8 }{
	{8, 8}, {1, 1}, {1, 1}, {2, 4}, {1, 2}, {1, 1}, {1, 1}, {2, 2}, {2, 2}, {2, 2}, {1, 1}, {1, 1}, {1, 1}, {1, 1},
	{2, 2}, {2, 2}, {1, 1}, {1, 1}, {4, 8}, {1, 3}, {4, 8}, {2, 12}, {8, 12}, {2, 12}, {2, 12}, {2, 6}, {1, 1}, {2, 4},
}

radio_parse :: proc(b: []u8, start, end: int) -> (r: Radio_Layer, ok: bool) {
	if start + 8 > end || b[start] != 0 do return
	size := int(endian.unchecked_get_u16le(b[start + 2:]))
	if size < 8 || start + size > end do return
	stop := start + size
	r.at = {i32(start), i32(stop)}
	first := endian.unchecked_get_u32le(b[start + 4:])
	at := start + 4
	for {
		if at + 4 > stop do return
		word := endian.unchecked_get_u32le(b[at:])
		at += 4
		if word & (1 << 31) == 0 do break
	}
	for field, bit in RADIO_FIELDS {
		if first & (1 << uint(bit)) == 0 do continue
		align := int(field.align)
		at = start + (at - start + align - 1) / align * align
		if at + int(field.size) > stop do break
		switch bit {
		case 0: r.clock = endian.unchecked_get_u64le(b[at:]); r.has += {.Clock}
		case 1: r.flags = b[at]; r.has += {.Flags}
		case 2: r.rate = b[at]; r.has += {.Rate}
		case 3:
			r.frequency, r.channel_flags = endian.unchecked_get_u16le(b[at:]), endian.unchecked_get_u16le(b[at + 2:])
			r.has += {.Channel}
		case 5: r.signal = i8(b[at]); r.has += {.Signal}
		case 6: r.noise = i8(b[at]); r.has += {.Noise}
		case 11: r.antenna = b[at]; r.has += {.Antenna}
		}
		at += int(field.size)
	}
	return r, true
}

wifi_parse :: proc(b: []u8, start, end: int) -> (w: Wifi_Layer, ok: bool) {
	if start + 10 > end do return
	first := b[start]
	w.version, w.type, w.subtype, w.flags = first & 3, Wifi_Type(first >> 2 & 3), first >> 4, b[start + 1]
	w.duration = endian.unchecked_get_u16le(b[start + 2:])
	size := 10
	switch w.type {
	case .Management: size = w.flags & WIFI_ORDER != 0 ? 28 : 24
	// Only two kinds of these have a single address.
	case .Control: size = w.subtype == 12 || w.subtype == 13 ? 10 : 16
	case .Data:
		size = w.flags & (WIFI_TO_NETWORK | WIFI_FROM_NETWORK) == WIFI_TO_NETWORK | WIFI_FROM_NETWORK ? 30 : 24
		if w.subtype & 8 != 0 {
			if start + size + 2 > end do return
			w.service, w.has_service = endian.unchecked_get_u16le(b[start + size:]), true
			size += w.flags & WIFI_ORDER != 0 ? 6 : 2
		}
	case .Extension:
	}
	if start + size > end do return
	w.at = {i32(start), i32(start + size)}
	w.address_count = size < 16 ? 1 : size < 24 ? 2 : size < 30 || w.type != .Data || w.flags & 3 != 3 ? 3 : 4
	PLACES := [4]int{4, 10, 16, 24}
	for n in 0 ..< int(w.address_count) do copy(w.addresses[n][:], b[start + PLACES[n]:][:6])
	if w.address_count >= 3 do w.sequence, w.has_sequence = endian.unchecked_get_u16le(b[start + 22:]), true
	return w, true
}

// Which address is whose depends on which way the frame goes. ok: this kind of frame says it.
wifi_destination :: proc(w: Wifi_Layer) -> (m: Mac, ok: bool) {
	return w.type == .Data && w.flags & WIFI_TO_NETWORK != 0 ? w.addresses[2] : w.addresses[0], true
}

wifi_source :: proc(w: Wifi_Layer) -> (m: Mac, ok: bool) {
	at := 1
	if w.type == .Data && w.flags & WIFI_FROM_NETWORK != 0 do at = w.flags & WIFI_TO_NETWORK != 0 ? 3 : 2
	return w.addresses[at], at < int(w.address_count)
}

wifi_station :: proc(w: Wifi_Layer) -> (m: Mac, ok: bool) {
	#partial switch w.type {
	case .Management: return w.addresses[2], true
	case .Data:
		switch w.flags & (WIFI_TO_NETWORK | WIFI_FROM_NETWORK) {
		case 0: return w.addresses[2], true
		case WIFI_TO_NETWORK: return w.addresses[0], true
		case WIFI_FROM_NETWORK: return w.addresses[1], true
		}
	}
	return
}

wifi_kind_words :: proc(w: Wifi_Layer) -> string {
	switch w.type {
	case .Management:
		switch w.subtype {
		case 0: return "Association Request"
		case 1: return "Association Response"
		case 2: return "Reassociation Request"
		case 3: return "Reassociation Response"
		case 4: return "Probe Request"
		case 5: return "Probe Response"
		case 6: return "Timing Advertisement"
		case 8: return "Beacon"
		case 9: return "ATIM"
		case 10: return "Disassociation"
		case 11: return "Authentication"
		case 12: return "Deauthentication"
		case 13: return "Action"
		case 14: return "Action No Ack"
		}
		return "Management (reserved)"
	case .Control:
		switch w.subtype {
		case 4: return "Beamforming Report Poll"
		case 5: return "VHT NDP Announcement"
		case 7: return "Control Wrapper"
		case 8: return "Block Ack Request"
		case 9: return "Block Ack"
		case 10: return "PS-Poll"
		case 11: return "RTS"
		case 12: return "CTS"
		case 13: return "ACK"
		case 14: return "CF-End"
		case 15: return "CF-End + CF-Ack"
		}
		return "Control (other)"
	case .Data:
		switch w.subtype {
		case 0: return "Data"
		case 4: return "Null (no data)"
		case 8: return "QoS Data"
		case 12: return "QoS Null (no data)"
		}
		return "Data (other)"
	case .Extension:
	}
	return "Extension"
}

wifi_management_parse :: proc(b: []u8, subtype: u8, start, end: int) -> (m: Wifi_Management, ok: bool) {
	m.at, m.elements = {i32(start), i32(end)}, {i32(start), i32(end)}
	switch subtype {
	case WIFI_PROBE: return m, true
	case WIFI_BEACON, WIFI_PROBE_ANSWER:
		if start + 12 > end do return
		m.clock, m.interval, m.abilities = endian.unchecked_get_u64le(b[start:]), endian.unchecked_get_u16le(b[start + 8:]), endian.unchecked_get_u16le(b[start + 10:])
		m.is_from_network = true
		m.elements.from += 12
		return m, true
	}
	return
}

// ── How a network describes itself ──

Wifi_Suites :: struct {
	is_there, has_group, has_abilities: bool,
	version, abilities:                 u16,
	group:                              u8,
	ciphers, keys:                      []u8, // four bytes each, and only the last one of them counts
}

// The slices lead into the packet, and the lists live as long as the call from outside.
Wifi_Elements :: struct {
	name:                                []u8,
	country:                             string,
	rates:                               [dynamic]u8, // in steps of half a megabit
	list:                                [dynamic][2]u8, // the kind and the size of each
	channel, primary, width:             int, // -1: it doesn't say
	rsn, wpa:                            Wifi_Suites,
	has_wps, is_4, is_5, is_6, is_7, is_40_wide: bool,
}

wifi_elements :: proc(b: []u8) -> (e: Wifi_Elements) {
	e.channel, e.primary, e.width = -1, -1, -1
	e.rates.allocator, e.list.allocator = context.temp_allocator, context.temp_allocator
	rest := b
	for len(rest) >= 2 {
		kind, size := rest[0], int(rest[1])
		if 2 + size > len(rest) do break
		v := rest[2:][:size]
		rest = rest[2 + size:]
		append(&e.list, [2]u8{kind, u8(size)})
		switch kind {
		case 0: e.name = v
		case 1, 50: for rate in v do append(&e.rates, rate & 0x7f)
		case 3: if size >= 1 do e.channel = int(v[0])
		case 7: if size >= 2 do e.country = visible(string(v[:2]), 2)
		case 45: e.is_4 = true
		case 48: e.rsn = wifi_suites(v)
		case 61:
			if size < 2 do continue
			e.primary, e.is_40_wide = int(v[0]), v[1] & 3 != 0 && v[1] & 4 != 0
		case 191: e.is_5 = true
		case 192: if size >= 1 do e.width = int(v[0])
		case 221:
			// Microsoft wrote the first WPA, and Wi-Fi Protected Setup, before there was a number for them.
			if size < 4 || v[0] != 0 || v[1] != 0x50 || v[2] != 0xf2 do continue
			if v[3] == 1 do e.wpa = wifi_suites(v[4:])
			if v[3] == 4 do e.has_wps = true
		case 255:
			if size < 1 do continue
			if v[0] == 35 do e.is_6 = true
			if v[0] == 108 do e.is_7 = true
		}
	}
	return
}

@(private = "file")
wifi_suites :: proc(b: []u8) -> (s: Wifi_Suites) {
	if len(b) < 2 do return
	s.is_there, s.version = true, endian.unchecked_get_u16le(b)
	if len(b) < 6 do return
	s.group, s.has_group = b[5], true
	list :: proc(rest: ^[]u8) -> (suites: []u8, ok: bool) {
		if len(rest) < 2 do return
		size := 4 * int(endian.unchecked_get_u16le(rest^))
		if 2 + size > len(rest) do return
		suites, rest^ = rest[2:][:size], rest[2 + size:]
		return suites, true
	}
	rest := b[6:]
	ok: bool
	if s.ciphers, ok = list(&rest); !ok do return
	if s.keys, ok = list(&rest); !ok do return
	if len(rest) >= 2 do s.abilities, s.has_abilities = endian.unchecked_get_u16le(rest), true
	return
}

// "" when the network hides it.
wifi_name :: proc(e: ^Wifi_Elements) -> string {
	for c in e.name do if c != 0 do return visible(string(e.name), 64)
	return ""
}

wifi_standard :: proc(e: ^Wifi_Elements) -> string {
	switch {
	case e.is_7: return "Wi-Fi 7 (be)"
	case e.is_6: return "Wi-Fi 6 (ax)"
	case e.is_5: return "Wi-Fi 5 (ac)"
	case e.is_4: return "Wi-Fi 4 (n)"
	}
	for rate in e.rates do if rate > 22 do return "802.11g"
	return "802.11b"
}

wifi_width :: proc(e: ^Wifi_Elements) -> int { // in MHz
	switch e.width {
	case 1: return 80
	case 2, 3: return 160
	}
	return e.is_40_wide ? 40 : 20
}

wifi_cipher_name :: proc(kind: u8) -> string {
	switch kind {
	case 1: return "WEP-40"
	case 2: return "TKIP"
	case 4: return "CCMP-128"
	case 5: return "WEP-104"
	case 6: return "BIP-CMAC-128"
	case 8: return "GCMP-128"
	case 9: return "GCMP-256"
	case 10: return "CCMP-256"
	case 11: return "BIP-GMAC-128"
	case 12: return "BIP-GMAC-256"
	case 13: return "BIP-CMAC-256"
	}
	return fmt.tprintf("suite %d", kind)
}

wifi_key_name :: proc(kind: u8) -> string {
	switch kind {
	case 1: return "802.1X"
	case 2: return "PSK"
	case 3: return "FT-802.1X"
	case 4: return "FT-PSK"
	case 5: return "802.1X-SHA256"
	case 6: return "PSK-SHA256"
	case 8: return "SAE"
	case 9: return "FT-SAE"
	case 11: return "802.1X-Suite-B"
	case 12: return "802.1X-Suite-B-192"
	case 18: return "OWE"
	case 24: return "SAE-EXT-KEY"
	case 25: return "FT-SAE-EXT-KEY"
	}
	return fmt.tprintf("AKM %d", kind)
}

wifi_suites_words :: proc(s: ^Wifi_Suites) -> string {
	names :: proc(suites: []u8, name: proc(kind: u8) -> string) -> string {
		list := make([dynamic]string, context.temp_allocator)
		for i := 3; i < len(suites); i += 4 do append(&list, name(suites[i]))
		return strings.join(list[:], "+", context.temp_allocator)
	}
	text := fmt.tprintf("version %d, group %s, pairwise %s, AKM %s", s.version, s.has_group ? wifi_cipher_name(s.group) : "-", names(s.ciphers, wifi_cipher_name), names(s.keys, wifi_key_name))
	return s.has_abilities ? fmt.tprintf("%s, capabilities 0x%04x", text, s.abilities) : text
}

// "WPA2/WPA3-Personal (CCMP-128)"
wifi_security :: proc(e: ^Wifi_Elements, is_private: bool) -> string {
	Way :: enum { Password, Company, Password_3, Company_3, Open }
	ways :: proc(s: ^Wifi_Suites) -> (found: bit_set[Way]) {
		for i := 3; i < len(s.keys); i += 4 do switch s.keys[i] {
		case 2, 4, 6: found += {.Password}
		case 1, 3, 5: found += {.Company}
		case 8, 9, 24, 25: found += {.Password_3}
		case 11, 12: found += {.Company_3}
		case 18: found += {.Open}
		}
		return
	}
	text: string
	if !e.rsn.is_there && !e.wpa.is_there {
		text = is_private ? "WEP" : "Open"
	} else {
		ciphers := make([dynamic]string, context.temp_allocator)
		for s in ([2]^Wifi_Suites{&e.wpa, &e.rsn}) do next: for i := 3; i < len(s.ciphers); i += 4 {
			name := wifi_cipher_name(s.ciphers[i])
			for known in ciphers do if known == name do continue next
			append(&ciphers, name)
		}
		new := ways(&e.rsn)
		all := new + ways(&e.wpa)
		kinds := make([dynamic]string, context.temp_allocator)
		if e.wpa.is_there do append(&kinds, "WPA")
		if e.rsn.is_there && (new & {.Password, .Company} != {} || len(e.rsn.keys) == 0) do append(&kinds, "WPA2")
		if new & {.Password_3, .Company_3} != {} do append(&kinds, "WPA3")
		text = strings.join(kinds[:], "/", context.temp_allocator)
		if all & {.Company, .Company_3} != {} do text = fmt.tprintf("%s-Enterprise", text)
		else if all & {.Password, .Password_3} != {} do text = fmt.tprintf("%s-Personal", text)
		if .Open in new && len(e.rsn.keys) == 4 do text = "OWE (Enhanced Open)"
		if len(ciphers) > 0 do text = fmt.tprintf("%s (%s)", text, strings.join(ciphers[:], "+", context.temp_allocator))
	}
	return e.has_wps ? fmt.tprintf("%s, WPS", text) : text
}

// 0 when it is on no channel.
wifi_channel :: proc(frequency: int) -> int {
	switch frequency {
	case 2412 ..= 2472: return (frequency - 2407) / 5
	case 2484: return 14
	case 5000 ..= 5895: return (frequency - 5000) / 5
	case 5955 ..= 7115: return (frequency - 5950) / 5
	}
	return 0
}

// `near`: a frequency it was heard on, because 6 GHz counts its channels from 1 again.
wifi_frequency :: proc(channel: int, near := 0) -> int {
	switch {
	case near >= 5925: return 5950 + 5 * channel
	case channel == 14: return 2484
	case channel >= 1 && channel <= 13: return 2407 + 5 * channel
	}
	return 5000 + 5 * channel
}
