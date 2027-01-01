package ice

import "core:strings"
import win "core:sys/windows"
import "core:time"

// What recording needs from Windows: something to sleep on, and the names of the networks.

Capture_Bell :: struct { packets, bell: win.HANDLE } // the first one belongs to Npcap

capture_bell_make :: proc(p: ^Pcap, handle: rawptr) -> (b: ^Capture_Bell, ok: bool) {
	return capture_bell_for((cast(proc "c" (handle: rawptr) -> win.HANDLE)p.waits_on)(handle))
}

capture_bell_for :: proc(packets: win.HANDLE) -> (b: ^Capture_Bell, ok: bool) {
	if packets == nil do return
	bell := win.CreateEventW(nil, false, false, nil)
	if bell == nil do return
	return new_clone(Capture_Bell{packets, bell}), true
}

// Whoever waits, or waits next, wakes up.
capture_bell_ring :: proc(b: ^Capture_Bell) { win.SetEvent(b.bell) }

// True when there is something to read.
capture_bell_wait :: proc(b: ^Capture_Bell, longest: time.Duration) -> bool {
	either := [2]win.HANDLE{b.bell, b.packets}
	return win.WaitForMultipleObjects(2, &either[0], false, win.DWORD(time.duration_milliseconds(longest)) + 1) == win.WAIT_OBJECT_0 + 1
}

capture_bell_free :: proc(b: ^Capture_Bell) {
	if b == nil do return
	win.CloseHandle(b.bell)
	free(b)
}

// ── Networks ──

// The names are numbers in braces here, so people get the description.
capture_rank :: proc(d: ^Pcap_Device, n: ^Capture_Network) -> int {
	description := visible(string(d.description), NAME_MAX)
	n.is_loopback = n.is_loopback || strings.has_suffix(n.name, "NPF_Loopback")
	n.is_wifi = d.flags & PCAP_WIRELESS != 0
	if !n.is_loopback do n.words = n.is_wifi ? "Wi-Fi" : description
	// A dozen of them are only there for the system itself.
	if strings.contains(description, "WAN Miniport") do return -1
	switch {
	case n.is_wifi && n.is_up: return 0
	case n.is_up && n.address != "" && !n.is_loopback: return 1
	case n.is_loopback: return 4
	case n.is_wifi: return 5
	case n.address != "": return 6
	}
	return 7
}

capture_extras :: proc() -> []Capture_Network { return nil }

capture_preferred :: proc(networks: []Capture_Network) -> string {
	for n in networks do if n.is_up && !n.is_loopback && n.address != "" && !strings.has_prefix(n.address, "169.254.") do return n.name
	return len(networks) > 0 ? networks[0].name : ""
}

capture_network_called :: proc(index: u32) -> string { return "" }

// Npcap has a way for some cards, but it takes another driver mode and leaves the Wi-Fi off when something goes wrong.
capture_no_monitor :: proc(n: Capture_Network) -> string {
	return "Ice can’t listen to Wi-Fi this way on Windows. It can record the network this computer is connected to."
}

Capture_Radio :: struct {}
capture_radio_open :: proc(name: string) -> (r: ^Capture_Radio, problem: string) { return nil, capture_no_monitor({}) }
capture_radio_tune :: proc(r: ^Capture_Radio, channel: int) -> (problem: string) { return capture_no_monitor({}) }
capture_radio_close :: proc(r: ^Capture_Radio) -> (problem: string) { return "" }
