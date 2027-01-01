package ice

import "core:encoding/endian"
import "core:fmt"
import "core:strings"

// Who an address belongs to, from the same table the Swift app ships (make-networks writes it). It is part of the
// program, so nothing is ever asked for over the network, and the system only loads the pages that are looked at.
@(rodata)
NETWORKS := #load("../../IceKit/Sources/IceKit/Resources/networks.bin")

ASN_APPLE :: 714

Owner :: struct {
	organization: string, // "" when nobody is known
	asn:          u32,
	country:      string, // two letters, or ""
}

NETWORKS_HEADER :: 32
NETWORKS_OWNER :: 16

Networks :: struct {
	bytes:                             []u8,
	ranges4, ranges6, owners, letters: int,
}

// A file that isn't whole knows nobody.
networks_open :: proc(bytes: []u8) -> (n: Networks) {
	if len(bytes) < NETWORKS_HEADER || string(bytes[:8]) != "ICENETS1" do return
	n = {bytes, networks_number(bytes, 8), networks_number(bytes, 12), networks_number(bytes, 16), networks_number(bytes, 20)}
	if len(bytes) != NETWORKS_HEADER + 12 * n.ranges4 + 36 * n.ranges6 + NETWORKS_OWNER * n.owners + n.letters do return {}
	return
}

@(private = "file")
networks_number :: proc(bytes: []u8, at: int) -> int {
	v, _ := endian.get_u32(bytes[at:], .Little)
	return int(v)
}

owner_of :: proc(a: Address) -> Owner {
	// Each thread opens it for itself, which is four numbers.
	@(thread_local) table: Networks
	@(thread_local) is_open: bool
	if !is_open do table, is_open = networks_open(NETWORKS), true
	return networks_owner(table, a)
}

networks_owner :: proc(n: Networks, a: Address) -> Owner {
	switch {
	case address_is_loopback(a): return {organization = "this computer"}
	case address_is_nearby(a): return {organization = "your local network"}
	case address_is_shared(a): return {organization = "your Tailscale network"}
	}
	index, ok := networks_find(n, a)
	if !ok do return {}
	owners := NETWORKS_HEADER + 12 * n.ranges4 + 36 * n.ranges6
	at := owners + NETWORKS_OWNER * index
	start := networks_number(n.bytes, at + 4)
	length, _ := endian.get_u16(n.bytes[at + 8:], .Little)
	if start + int(length) > n.letters do return {}
	names := owners + NETWORKS_OWNER * n.owners
	o := Owner{asn = u32(networks_number(n.bytes, at)), organization = organization_name(string(n.bytes[names + start:][:length]))}
	if n.bytes[at + 10] != 0 do o.country = string(n.bytes[at + 10:][:2])
	return o
}

// Which of the owners has an address.
@(private = "file")
networks_find :: proc(n: Networks, a: Address) -> (index: int, ok: bool) {
	a := a
	if len(n.bytes) == 0 do return
	if !a.is_v6 {
		value := int(endian.unchecked_get_u32be(a.bytes[:4]))
		ends := NETWORKS_HEADER + 4 * n.ranges4
		low, high := 0, n.ranges4
		for low < high {
			middle := (low + high) / 2
			if networks_number(n.bytes, NETWORKS_HEADER + 4 * middle) <= value do low = middle + 1
			else do high = middle
		}
		if low == 0 || networks_number(n.bytes, ends + 4 * (low - 1)) < value do return
		index = networks_number(n.bytes, ends + 4 * n.ranges4 + 4 * (low - 1))
	} else {
		starts := NETWORKS_HEADER + 12 * n.ranges4
		ends := starts + 16 * n.ranges6
		half :: proc(b: []u8, part, place: int) -> u64 { v, _ := endian.get_u64(b[part + 8 * place:], .Little); return v }
		hi, lo := endian.unchecked_get_u64be(a.bytes[:8]), endian.unchecked_get_u64be(a.bytes[8:])
		is_upto :: proc(b: []u8, part, place: int, hi, lo: u64) -> bool {
			h := half(b, part, 2 * place)
			return h < hi || h == hi && half(b, part, 2 * place + 1) <= lo
		}
		low, high := 0, n.ranges6
		for low < high {
			middle := (low + high) / 2
			if is_upto(n.bytes, starts, middle, hi, lo) do low = middle + 1
			else do high = middle
		}
		if low == 0 do return
		h, l := half(n.bytes, ends, 2 * (low - 1)), half(n.bytes, ends, 2 * (low - 1) + 1)
		if h < hi || h == hi && l < lo do return
		index = networks_number(n.bytes, ends + 16 * n.ranges6 + 4 * (low - 1))
	}
	return index, index < n.owners
}

// What a network is for, in a word or two. "" when nobody is known.
network_kind :: proc(a: Address) -> string {
	n := networks_open(NETWORKS)
	index, ok := networks_find(n, a)
	if !ok do return ""
	switch n.bytes[NETWORKS_HEADER + 12 * n.ranges4 + 36 * n.ranges6 + NETWORKS_OWNER * index + 12] {
	case 0: return "ISP / Network"
	case 1: return "CDN"
	case 2: return "Cloud / Hosting"
	case 3: return "Platform"
	case 4: return "VPN / Proxy"
	}
	return ""
}

// For the few addresses that the table doesn't know, the name can still say whose they are.
owner_by_name :: proc(host: string) -> Owner {
	switch {
	case is_site_like(host, "apple.com"), is_site_like(host, "icloud.com"): return {"Apple", ASN_APPLE, "US"}
	case is_site_like(host, "amazonaws.com"): return {"Amazon", 16_509, ""}
	case is_site_like(host, "googleapis.com"), is_site_like(host, "googleusercontent.com"): return {"Google", 15_169, ""}
	}
	return {}
}

// "Google LLC" is Google. Always a part of what came in, so nothing is allocated.
organization_name :: proc(raw: string) -> string {
	switch raw {
	case "GitHub / Microsoft": return "GitHub"
	case "Apple Inc.", "Apple Services": return "Apple"
	case "Amazon.com", "Amazon.com, Inc.", "Amazon AWS": return "Amazon"
	case "Meta Platforms", "Meta Platforms, Inc.": return "Meta"
	case "GitHub Pages / Fastly", "Fastly CDN": return "Fastly"
	case "External Network": return ""
	}
	name := raw
	for ending in ([?]string{", Inc.", ", Inc", " Inc.", ", LLC", " LLC", ", PBC", " Corporation", " Ltd.", " GmbH", ", L.L.C."}) {
		name = strings.trim_suffix(name, ending)
	}
	// The registry puts its own code first: "EXAMPLE-AS Example Hosting".
	if space := strings.index_byte(name, ' '); space > 0 {
		code := name[:space]
		is_code := strings.contains_rune(code, '-')
		for c in transmute([]u8)code do if c >= 'a' && c <= 'z' do is_code = false
		if is_code do name = name[space + 1:]
	}
	return name
}

asn_text :: proc(o: Owner) -> string { return o.asn == 0 ? "" : fmt.tprintf("AS%d", o.asn) }
