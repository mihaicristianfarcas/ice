package ice

import "core:strings"
import "core:time"

// Which network a connection goes through: its own address says so, because each address of this computer belongs to one
// interface. Nothing is guessed. An address that nobody has is "", and that is what the connection says as well.

Way :: struct {
	address: Address,
	name:    string, // "en0", "utun4", "wlan0", "Ethernet"
	is_vpn:  bool,
}

// Not to be shared between threads. The monitor has one, and so has the examiner.
Ways :: struct {
	list:    [dynamic]Way,
	read_at: time.Tick,
	is_read: bool,
}

WAYS_MAX :: 1_024
// An address that isn't in the list is a reason to read it again, but not for each connection of a program that uses many.
WAYS_AGAIN :: 1 * time.Second
WAYS_OLD :: 10 * time.Second

ways_free :: proc(w: ^Ways) {
	for way in w.list do delete(way.name)
	delete(w.list)
	w^ = {}
}

ways_refresh :: proc(w: ^Ways, older_than: time.Duration) {
	if w.is_read && time.tick_since(w.read_at) < older_than do return
	for way in w.list do delete(way.name)
	clear(&w.list)
	ways_read(&w.list)
	w.read_at, w.is_read = time.tick_now(), true
}

way_of :: proc(w: ^Ways, a: Address) -> (way: Way, ok: bool) {
	if address_is_none(a) do return
	ways_refresh(w, WAYS_OLD)
	for _ in 0 ..< 2 {
		for x in w.list do if x.address == a do return x, true
		ways_refresh(w, WAYS_AGAIN)
	}
	return
}

// A tunnel that has an address of its own. The system keeps some without one, for itself.
ways_have_vpn :: proc(w: ^Ways) -> bool {
	ways_refresh(w, WAYS_OLD)
	for x in w.list do if x.is_vpn && !address_is_link_local(x.address) do return true
	return false
}

address_is_link_local :: proc(a: Address) -> bool {
	if a.is_v6 do return a.bytes[0] == 0xfe && a.bytes[1] & 0xc0 == 0x80
	return a.bytes[0] == 169 && a.bytes[1] == 254
}

// The names that tunnels have on macOS, and mostly on Linux.
is_tunnel_name :: proc(name: string) -> bool {
	for start in ([?]string{"utun", "ipsec", "ppp"}) do if strings.has_prefix(name, start) do return true
	return false
}
