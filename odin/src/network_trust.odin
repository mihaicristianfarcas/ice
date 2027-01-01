package ice

import "core:strconv"
import "core:strings"

// Which mode goes with the network this computer is on: a stricter one on Wi-Fi that the reader doesn't trust, and what
// they had before once it is left.
//
// It only ever undoes what it did itself. A mode the reader chooses stands, wherever they are.

// Unknown is neither of them, or not online. Between two networks as well, so nothing changes yet.
Network_Kind :: enum u8 { Unknown, Cable, Wifi }

// `name` is "" when the system hides it. `signature` is the router, by its address and hardware address, so another network
// with the same name isn't trusted, and trust works without a name. It is "" while the system doesn't know the router.
Network_Place :: struct {
	kind:            Network_Kind,
	name, signature: string,
}

Network_Trust :: struct {
	is_on:       bool,
	trusted:     []Trusted_Network, // borrowed. One without a signature is trusted by its name alone
	strict_mode: Firewall_Mode,
	held:        Network_Held,
}

// What was done about the network this computer is on. Kept over a restart, otherwise the stricter mode would stay for good
// after Ice was quit on such a network. Plain data: it goes through `wire_put` and `wire_free`.
Network_Held :: struct {
	is_held:    bool,
	place:      Network_Place,
	has_before: bool, // false once the reader chose a mode here
	before:     Firewall_Mode, // comes back when the network is left
	set, asked: Firewall_Mode,
}

// Whether two readings describe the same network, also when the system said the name a little after the router.
network_is_same :: proc(a, b: Network_Place) -> bool {
	if a.kind == .Wifi && b.kind == .Wifi && a.signature != "" && b.signature != "" do return a.signature == b.signature
	return a == b
}

network_is_trusted :: proc(trusted: []Trusted_Network, p: Network_Place) -> bool {
	if p.kind != .Wifi do return false
	if p.signature != "" do for t in trusted do if t.signature == p.signature do return true
	if p.name == "" do return false
	// A name that belongs to a router never trusts a different one that claims the same name.
	for t in trusted do if t.signature != "" && t.name == p.name do return false
	for t in trusted do if t.signature == "" && t.name == p.name do return true
	return false
}

// The new list, for the settings to keep. It lives in the temp allocator, and its texts are borrowed from both.
network_trust :: proc(trusted: []Trusted_Network, p: Network_Place) -> []Trusted_Network {
	list := make([dynamic]Trusted_Network, context.temp_allocator)
	if p.kind != .Wifi || p.name == "" && p.signature == "" { append(&list, ..trusted); return list[:] }
	name := p.name
	for t in trusted {
		if t.signature == p.signature && (p.signature != "" || t.name == p.name) {
			if name == "" do name = t.name
			continue
		}
		// It had only its name so far. Now its router is known.
		if t.signature == "" && t.name == p.name do continue
		append(&list, t)
	}
	append(&list, Trusted_Network{p.signature, name})
	return list[:]
}

network_untrust :: proc(trusted: []Trusted_Network, p: Network_Place) -> []Trusted_Network {
	list := make([dynamic]Trusted_Network, context.temp_allocator)
	for t in trusted {
		is_it := p.kind == .Wifi && (p.signature != "" && t.signature == p.signature || p.name != "" && t.name == p.name && (t.signature == "" || p.signature == ""))
		if !is_it do append(&list, t)
	}
	return list[:]
}

// As long as nothing is trusted there is nothing to compare with.
network_is_untrusted :: proc(t: ^Network_Trust, p: Network_Place) -> bool {
	return t.is_on && len(t.trusted) > 0 && p.kind == .Wifi && !network_is_trusted(t.trusted, p)
}

// Call it when the network changed, or any of the settings here. `changes`: `next` is the mode to change to. The texts in
// `held` belong to it.
network_change :: proc(t: ^Network_Trust, p: Network_Place, mode: Firewall_Mode) -> (next: Firewall_Mode, changes: bool) {
	h := &t.held
	if p.kind == .Unknown && t.is_on do return mode, false
	// Somebody chose another one since. That stands.
	if h.is_held && h.has_before && h.set != mode do h.has_before = false
	if !network_is_untrusted(t, p) {
		before, had := h.before, h.is_held && h.has_before
		wire_free(h)
		h^ = {}
		return had ? before : mode, had && before != mode
	}
	if h.is_held && h.asked == t.strict_mode && network_is_same(h.place, p) do return mode, false
	before := h.is_held && h.has_before ? h.before : mode
	// A computer that is stricter already stays that way.
	next = mode_strictness(t.strict_mode) > mode_strictness(before) ? t.strict_mode : before
	fresh := Network_Held{true, {p.kind, strings.clone(p.name), strings.clone(p.signature)}, true, before, next, t.strict_mode}
	wire_free(h)
	h^ = fresh
	return next, next != mode
}

// Whoever blocks something here wants it blocked at home as well. Nothing happens where there is nothing to go back to.
network_set_mode_elsewhere :: proc(t: ^Network_Trust, mode: Firewall_Mode) {
	if t.held.is_held && t.held.has_before do t.held.before = mode
}

// Asking also follows the rules. The order of the modes in the enum is another one, so they can't be compared directly.
mode_strictness :: proc(mode: Firewall_Mode) -> int {
	switch mode {
	case .Watch: return 0
	case .Rules: return 1
	case .Ask: return 2
	case .Lockdown: return 3
	}
	return 0
}

// The address of the router, for showing. The text is part of the signature.
network_router :: proc(signature: string) -> string {
	rest := signature
	for part in strings.split_iterator(&rest, ";") {
		name, _, value := strings.partition(part, "=")
		if (name == "IPv4.Router" || name == "IPv6.Router") && strings.trim_space(value) != "" do return strings.trim_space(value)
	}
	return ""
}

// In the temp allocator, "" when one of the two isn't known. macOS writes 02:00:00:00:00:00 where it doesn't want to say.
network_signature :: proc(family, router, hardware: string) -> string {
	mac := strings.to_lower(hardware, context.temp_allocator)
	if router == "" || mac == "" || mac == "00:00:00:00:00:00" || is_hidden_hardware(mac) do return ""
	return strings.concatenate({family, ".Router=", router, ";", family, ".RouterHardwareAddress=", mac}, context.temp_allocator)
}

is_hidden_hardware :: proc(text: string) -> bool {
	lower := strings.to_lower(text, context.temp_allocator)
	return strings.contains(lower, "02:00:00:00:00:00") || strings.contains(lower, "=2:0:0:0:0:0") || lower == "2:0:0:0:0:0"
}

// ── What Linux writes down, read here so that every test machine tries it ──

// The way to everywhere from /proc/net/route, over anything but a tunnel: `tunnels` are the names that are one.
route_default :: proc(text: string, tunnels: []string) -> (name: string, router: Address, ok: bool) {
	best := max(int)
	rest := text
	lines: for line in strings.split_lines_iterator(&rest) {
		f := strings.fields(line, context.temp_allocator)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" || len(f[2]) != 8 do continue
		for t in tunnels do if t == f[0] do continue lines
		gateway, is_hex := strconv.parse_u64(f[2], 16)
		metric, is_number := strconv.parse_int(f[6], 10)
		if !is_hex || !is_number || metric >= best do continue
		best, name, ok = metric, f[0], true
		router = address_v4(u8(gateway), u8(gateway >> 8), u8(gateway >> 16), u8(gateway >> 24))
	}
	return
}

// The hardware address from /proc/net/arp.
arp_find :: proc(text, address, name: string) -> string {
	rest := text
	for line in strings.split_lines_iterator(&rest) {
		f := strings.fields(line, context.temp_allocator)
		if len(f) >= 6 && f[0] == address && f[5] == name do return f[3]
	}
	return ""
}
