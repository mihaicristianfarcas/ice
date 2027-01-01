package ice

import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/linux"
import "core:sys/posix"
import "core:time"

// What recording needs from Linux: something to sleep on, the names of the networks, and the Wi-Fi radio.

// True when a packet is there. The library's own waiting has no end on a quiet network.
pcap_waits :: proc(p: ^Pcap, handle: rawptr, longest: i32) -> bool {
	ready := posix.pollfd{fd = pcap_descriptor(p, handle), events = {.IN}}
	if ready.fd < 0 { // not every card can be waited for. Then it has to be asked again and again
		time.sleep(50 * time.Millisecond)
		return true
	}
	return posix.poll(&ready, 1, longest) > 0
}

@(private = "file")
pcap_descriptor :: proc(p: ^Pcap, handle: rawptr) -> posix.FD {
	return posix.FD((cast(proc "c" (handle: rawptr) -> c.int)p.waits_on)(handle))
}

// The bell is a pipe with room for one ring after the other.
Capture_Bell :: struct { packets: posix.FD, out, into: linux.Fd }

capture_bell_make :: proc(p: ^Pcap, handle: rawptr) -> (b: ^Capture_Bell, ok: bool) { return capture_bell_for(c.int(pcap_descriptor(p, handle))) }

capture_bell_for :: proc(fd: c.int) -> (b: ^Capture_Bell, ok: bool) {
	if fd < 0 do return
	ends: [2]linux.Fd
	if linux.pipe2(&ends, {.CLOEXEC, .NONBLOCK}) != nil do return
	return new_clone(Capture_Bell{posix.FD(fd), ends[0], ends[1]}), true
}

// Whoever waits, or waits next, wakes up.
capture_bell_ring :: proc(b: ^Capture_Bell) { linux.write(b.into, {1}) }

// True when there is something to read.
capture_bell_wait :: proc(b: ^Capture_Bell, longest: time.Duration) -> bool {
	both := [2]posix.pollfd{{fd = b.packets, events = {.IN}}, {fd = posix.FD(b.out), events = {.IN}}}
	if posix.poll(&both[0], 2, i32(time.duration_milliseconds(longest)) + 1) <= 0 do return false
	if both[1].revents != {} {
		rings: [64]u8
		linux.read(b.out, rings[:])
	}
	return both[0].revents != {}
}

capture_bell_free :: proc(b: ^Capture_Bell) {
	if b == nil do return
	linux.close(b.out)
	linux.close(b.into)
	free(b)
}

// ── Networks ──

capture_rank :: proc(d: ^Pcap_Device, n: ^Capture_Network) -> int {
	if n.name == "any" {
		n.words, n.is_up = "Every network", true
		return 0
	}
	// The library also lists what isn't a network: Bluetooth, USB, and what other programs log.
	for prefix in ([]string{"bluetooth", "nflog", "nfqueue", "dbus-", "usbmon"}) do if strings.has_prefix(n.name, prefix) do return -1
	n.is_wifi = os.exists(fmt.tprintf("/sys/class/net/%s/phy80211", n.name))
	n.can_monitor = n.is_wifi
	if n.is_wifi do n.words = "Wi-Fi"
	switch {
	case n.is_wifi: return 1
	case n.is_loopback: return 4
	case n.is_up && n.address != "": return 3
	case n.address != "": return 5
	}
	return n.is_up ? 6 : -1
}

capture_extras :: proc() -> []Capture_Network { return nil }

// Linux has one for all of them.
capture_preferred :: proc(networks: []Capture_Network) -> string { return len(networks) > 0 ? networks[0].name : "" }

capture_network_called :: proc(index: u32) -> string {
	name: [64]u8
	return posix.if_indextoname(index, raw_data(name[:])) == nil ? "" : strings.clone_from_cstring(cstring(raw_data(name[:])), context.temp_allocator)
}

capture_no_monitor :: proc(n: Capture_Network) -> string {
	return n.name == "any" ? "Choose a Wi-Fi card to listen to other networks." : fmt.tprintf("Only Wi-Fi can listen to other networks, and %s isn’t that.", n.name)
}

// ── The radio ──

// The kernel is asked itself, over a socket (generic netlink, nl80211). libpcap can do it only where it was built with yet
// another library, and changing the channel it can’t do at all.
Capture_Radio :: struct {
	socket:     linux.Fd,
	family:     u16, // the kernel's number for nl80211
	index:      u32, // of the card
	name:       string, // owned
	was_kind:   u32, // what it was before
	was_up:     bool,
	sequence:   u32,
}

@(private = "file")
GENERIC :: 16
@(private = "file")
CONTROL_FAMILY :: 16
@(private = "file")
KIND_MONITOR :: 6
@(private = "file")
GET_INTERFACE :: 5
@(private = "file")
SET_INTERFACE :: 6
@(private = "file")
SET_WIPHY :: 2
@(private = "file")
ATTRIBUTE_INDEX :: 3
@(private = "file")
ATTRIBUTE_KIND :: 5
@(private = "file")
ATTRIBUTE_FREQUENCY :: 38
@(private = "file")
ATTRIBUTE_CHANNEL_KIND :: 39

@(private = "file")
Netlink_Attribute :: struct { kind: u16, value: []u8 }

@(private = "file")
number_bytes :: proc(v: u32) -> []u8 {
	b := make([]u8, 4, context.temp_allocator)
	endian.unchecked_put_u32le(b, v)
	return b
}

// Asks one thing. `answer` is what came back behind the header, empty for a plain yes.
@(private = "file")
netlink_ask :: proc(r: ^Capture_Radio, family: u16, command: u8, attributes: ..Netlink_Attribute) -> (answer: []u8, err: linux.Errno) {
	r.sequence += 1
	b := make([dynamic]u8, 20, context.temp_allocator)
	for a in attributes {
		head: [4]u8
		endian.unchecked_put_u16le(head[0:], u16(4 + len(a.value)))
		endian.unchecked_put_u16le(head[2:], a.kind)
		append(&b, ..head[:])
		append(&b, ..a.value)
		for len(b) % 4 != 0 do append(&b, 0)
	}
	REQUEST_AND_YES :: 0x1 | 0x4
	endian.unchecked_put_u32le(b[0:], u32(len(b)))
	endian.unchecked_put_u16le(b[4:], family)
	endian.unchecked_put_u16le(b[6:], REQUEST_AND_YES)
	endian.unchecked_put_u32le(b[8:], r.sequence)
	b[16], b[17] = command, 1
	linux.send(r.socket, b[:], {}) or_return

	room := make([]u8, 32_768, context.temp_allocator)
	for _ in 0 ..< 32 { // the answer and the yes can come one after the other
		ready := posix.pollfd{fd = posix.FD(r.socket), events = {.IN}}
		if posix.poll(&ready, 1, 3_000) <= 0 do return nil, .ETIMEDOUT
		n := linux.recv(r.socket, room, {}) or_return
		rest := room[:n]
		for len(rest) >= 16 {
			size := int(endian.unchecked_get_u32le(rest))
			if size < 16 || size > len(rest) do break
			kind, sequence := endian.unchecked_get_u16le(rest[4:]), endian.unchecked_get_u32le(rest[8:])
			if sequence == r.sequence {
				ERROR :: 2
				if kind == ERROR && size >= 20 do return answer, linux.Errno(-i32(endian.unchecked_get_u32le(rest[16:])))
				if kind == family && size >= 20 do answer = strings_clone_bytes(rest[20:size])
			}
			rest = rest[min(len(rest), (size + 3) & ~int(3)):]
		}
	}
	return answer, .ETIMEDOUT
}

@(private = "file")
strings_clone_bytes :: proc(b: []u8) -> []u8 { return transmute([]u8)strings.clone(string(b), context.temp_allocator) }

@(private = "file")
netlink_find :: proc(answer: []u8, kind: u16) -> []u8 {
	rest := answer
	for len(rest) >= 4 {
		size := int(endian.unchecked_get_u16le(rest))
		if size < 4 || size > len(rest) do break
		if endian.unchecked_get_u16le(rest[2:]) & 0x3fff == kind do return rest[4:size]
		rest = rest[min(len(rest), (size + 3) & ~int(3)):]
	}
	return nil
}

@(private = "file")
radio_wrong :: proc(what, name: string, err: linux.Errno) -> string {
	if err == .EPERM || err == .EACCES do return "Ice can’t record packets by itself, because that takes an administrator’s permission. It can as soon as its service runs."
	return fmt.tprintf("%s on %s: %s", what, name, posix.strerror(posix.Errno(err)))
}

capture_radio_open :: proc(name: string) -> (radio: ^Capture_Radio, problem: string) {
	index := u32(posix.if_nametoindex(strings.clone_to_cstring(name, context.temp_allocator)))
	if index == 0 do return nil, "No Wi-Fi interface found"
	socket, err := linux.socket(.NETLINK, .RAW, {.CLOEXEC}, linux.Protocol(GENERIC))
	if err != nil do return nil, radio_wrong("Monitor mode not supported", name, err)
	r := new_clone(Capture_Radio{socket = socket, index = index, name = strings.clone(name)})
	defer if problem != "" do radio_free(r)

	CONTROL_ASK :: 3
	CONTROL_NAME :: 2
	CONTROL_NUMBER :: 1
	answer: []u8
	answer, err = netlink_ask(r, CONTROL_FAMILY, CONTROL_ASK, {CONTROL_NAME, transmute([]u8)string("nl80211\x00")})
	number := netlink_find(answer, CONTROL_NUMBER)
	if err != nil || len(number) < 2 do return nil, fmt.tprintf("Monitor mode not supported on %s", name)
	r.family = endian.unchecked_get_u16le(number)
	answer, err = netlink_ask(r, r.family, GET_INTERFACE, {ATTRIBUTE_INDEX, number_bytes(index)})
	kind := netlink_find(answer, ATTRIBUTE_KIND)
	if err != nil || len(kind) < 4 do return nil, radio_wrong("Monitor mode not supported", name, err)
	r.was_kind = endian.unchecked_get_u32le(kind)
	r.was_up, err = card_switch(name, true)
	if err != nil do return nil, radio_wrong("Can’t switch the radio", name, err)
	if r.was_kind == KIND_MONITOR do return r, ""

	if err = radio_become(r, KIND_MONITOR); err != nil {
		problem = radio_wrong("Monitor mode not supported", name, err)
		radio_become(r, r.was_kind)
		if !r.was_up do card_switch(name, false)
		return nil, problem
	}
	return r, ""
}

// A card only changes what it is while it is off.
@(private = "file")
radio_become :: proc(r: ^Capture_Radio, kind: u32) -> linux.Errno {
	card_switch(r.name, false) or_return
	_, err := netlink_ask(r, r.family, SET_INTERFACE, {ATTRIBUTE_INDEX, number_bytes(r.index)}, {ATTRIBUTE_KIND, number_bytes(kind)})
	_, up_err := card_switch(r.name, true)
	return err != nil ? err : up_err
}

@(private = "file")
card_switch :: proc(name: string, is_on: bool) -> (was_on: bool, err: linux.Errno) {
	Ask :: struct { name: [16]u8, flags: i16, _: [22]u8 }
	GET_FLAGS :: 0x8913
	SET_FLAGS :: 0x8914
	UP :: 1
	socket := linux.socket(.INET, .DGRAM, {.CLOEXEC}, .HOPOPT) or_return
	defer linux.close(socket)
	ask: Ask
	copy(ask.name[:15], name)
	if status := int(linux.ioctl(socket, GET_FLAGS, uintptr(&ask))); status < 0 do return false, linux.Errno(-status)
	was_on = ask.flags & UP != 0
	if was_on == is_on do return
	ask.flags ~= UP
	if status := int(linux.ioctl(socket, SET_FLAGS, uintptr(&ask))); status < 0 do err = linux.Errno(-status)
	return
}

capture_radio_tune :: proc(r: ^Capture_Radio, channel: int) -> (problem: string) {
	if r == nil do return "No Wi-Fi interface found"
	WITHOUT_HT :: 0
	_, err := netlink_ask(r, r.family, SET_WIPHY, {ATTRIBUTE_INDEX, number_bytes(r.index)}, {ATTRIBUTE_FREQUENCY, number_bytes(u32(wifi_frequency(channel)))}, {ATTRIBUTE_CHANNEL_KIND, number_bytes(WITHOUT_HT)})
	if err == .EINVAL do return fmt.tprintf("Channel %d is not supported by this Wi-Fi adapter", channel)
	return err == nil ? "" : radio_wrong(fmt.tprintf("Can’t change to channel %d", channel), r.name, err)
}

// Whatever joins networks on this computer sees the card come back, and connects it again.
capture_radio_close :: proc(r: ^Capture_Radio) -> (problem: string) {
	err: linux.Errno
	if r.was_kind != KIND_MONITOR do err = radio_become(r, r.was_kind)
	if !r.was_up do card_switch(r.name, false)
	if err != nil do problem = radio_wrong("Can’t bring the Wi-Fi back", r.name, err)
	radio_free(r)
	return
}

@(private = "file")
radio_free :: proc(r: ^Capture_Radio) {
	linux.close(r.socket)
	delete(r.name)
	free(r)
}
