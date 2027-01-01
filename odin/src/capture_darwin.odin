package ice

import "base:intrinsics"
import "base:runtime"
import "core:c"
import "core:dynlib"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/kqueue"
import "core:sys/posix"
import "core:time"
import NS "core:sys/darwin/Foundation"

// What recording needs from macOS: something to sleep on, the names of the networks, and the Wi-Fi radio.

// `poll` doesn't know what packets come from, a kernel queue does. Everything in it stays until it is taken out.
Capture_Bell :: struct { queue: kqueue.KQ }
@(private = "file")
BELL :: 1

capture_bell_make :: proc(p: ^Pcap, handle: rawptr) -> (b: ^Capture_Bell, ok: bool) {
	fd := (cast(proc "c" (handle: rawptr) -> c.int)p.waits_on)(handle)
	return capture_bell_for(fd)
}

capture_bell_for :: proc(fd: c.int) -> (b: ^Capture_Bell, ok: bool) {
	if fd < 0 do return
	queue, err := kqueue.kqueue()
	if err != nil do return
	watched := [?]kqueue.KEvent{{ident = uintptr(fd), filter = .Read, flags = {.Add}}, {ident = BELL, filter = .User, flags = {.Add, .Clear}}}
	if _, err = kqueue.kevent(queue, watched[:], nil, nil); err != nil {
		posix.close(posix.FD(queue))
		return
	}
	return new_clone(Capture_Bell{queue}), true
}

// Whoever waits, or waits next, wakes up.
capture_bell_ring :: proc(b: ^Capture_Bell) {
	event := [1]kqueue.KEvent{{ident = BELL, filter = .User}}
	event[0].fflags.user = {.Trigger}
	kqueue.kevent(b.queue, event[:], nil, nil)
}

// True when there is something to read.
capture_bell_wait :: proc(b: ^Capture_Bell, longest: time.Duration) -> bool {
	event: [1]kqueue.KEvent
	limit := posix.timespec{tv_sec = posix.time_t(longest / time.Second), tv_nsec = c.long(longest % time.Second)}
	n, _ := kqueue.kevent(b.queue, nil, event[:], &limit)
	return n > 0 && event[0].filter == .Read
}

capture_bell_free :: proc(b: ^Capture_Bell) {
	if b == nil do return
	posix.close(posix.FD(b.queue))
	free(b)
}

// ── Networks ──

@(private = "file", rodata)
SHOWN := []string{"en", "lo", "utun", "bridge", "awdl", "ap", "anpi", "gif", "stf"}

capture_rank :: proc(d: ^Pcap_Device, n: ^Capture_Network) -> int {
	is_shown := false
	for prefix in SHOWN do if strings.has_prefix(n.name, prefix) do is_shown = true
	// Only the card that joins networks can listen to all of them. The others that use the radio are Apple's own.
	n.is_wifi = n.name == wifi_card()
	n.can_monitor = n.is_wifi
	if n.is_wifi do n.words = "Wi-Fi"
	is_tunnel := strings.has_prefix(n.name, "utun")
	if is_tunnel do n.words = fmt.tprintf("Tunnel %s", n.name)
	is_there := n.is_up || d.flags & PCAP_UP != 0 && n.address != ""
	switch {
	case !is_shown || !(is_there || n.is_wifi || n.is_loopback): return -1
	case n.is_wifi: return 0
	case strings.has_prefix(n.name, "en") && n.address != "": return 1
	case n.is_loopback: return 4
	case is_tunnel && n.address != "": return 5
	case n.address != "": return 6
	}
	return 7
}

capture_extras :: proc() -> []Capture_Network {
	all := make([]Capture_Network, 1, context.temp_allocator)
	all[0] = {name = "pktap,all", words = "All, with app names", is_up = true}
	return all
}

// The network this Mac uses, which isn't always Wi-Fi. Choosing where a packet would go sends none.
capture_preferred :: proc(networks: []Capture_Network) -> string {
	if socket, err := net.make_unbound_udp_socket(.IP4); err == nil {
		defer net.close(socket)
		to := posix.sockaddr_in{sin_family = .INET, sin_port = 9}
		to.sin_len = size_of(to)
		to.sin_addr.s_addr = transmute(posix.in_addr_t)[4]u8{192, 0, 2, 1}
		from: posix.sockaddr_in
		size := posix.socklen_t(size_of(from))
		if posix.connect(posix.FD(socket), cast(^posix.sockaddr)&to, size_of(to)) == .OK && posix.getsockname(posix.FD(socket), cast(^posix.sockaddr)&from, &size) == .OK {
			b := transmute([4]u8)from.sin_addr.s_addr
			own := address_text(address_v4(b[0], b[1], b[2], b[3]))
			for n in networks do if n.address == own do return n.name
		}
	}
	for n in networks do if n.is_up && !n.is_loopback && n.address != "" do return n.name
	return len(networks) > 0 ? networks[0].name : ""
}

capture_network_called :: proc(index: u32) -> string { return "" }

capture_no_monitor :: proc(n: Capture_Network) -> string {
	return fmt.tprintf("Only the Wi-Fi of this Mac can listen to other networks, and %s isn’t that.", n.name)
}

// ── The radio ──

// macOS only hands out what is in the air while it isn't connected. There are only Objective-C words for that, in a framework
// that nothing else needs, so it is loaded when somebody asks.
Capture_Radio :: struct { is_cut: bool }

@(private = "file")
wlan: struct { once: sync.Once, class: ^NS.Object, name: string }

@(private = "file")
wlan_load :: proc() {
	sync.once_do(&wlan.once, proc() {
		framework, is_there := dynlib.load_library("/System/Library/Frameworks/CoreWLAN.framework/CoreWLAN")
		if !is_there do return
		class, _ := dynlib.symbol_address(framework, "OBJC_CLASS_$_CWWiFiClient")
		wlan.class = cast(^NS.Object)class
		NS.scoped_autoreleasepool()
		card := wifi_interface()
		if card == nil do return
		name := intrinsics.objc_send(^NS.String, card, "interfaceName")
		// Stays as long as Ice runs, like the framework.
		if name != nil do wlan.name = strings.clone(name->odinString(), runtime.heap_allocator())
	})
}

@(private = "file")
wifi_card :: proc() -> string {
	wlan_load()
	return wlan.name
}

// Belongs to the pool around it.
@(private = "file")
wifi_interface :: proc() -> ^NS.Object {
	if wlan.class == nil do return nil
	client := intrinsics.objc_send(^NS.Object, wlan.class, "sharedWiFiClient")
	return client == nil ? nil : intrinsics.objc_send(^NS.Object, client, "interface")
}

@(private = "file")
error_words :: proc(error: ^NS.Object) -> string {
	if error == nil do return "macOS didn’t say why"
	text := intrinsics.objc_send(^NS.String, error, "localizedDescription")
	return text == nil ? "macOS didn’t say why" : strings.clone(text->odinString(), context.temp_allocator)
}

capture_radio_open :: proc(name: string) -> (r: ^Capture_Radio, problem: string) {
	p := pcap_library()
	message: [256]u8
	// Whether it works at all comes first, because the next step takes this Mac off its network.
	handle := p.create(strings.clone_to_cstring(name, context.temp_allocator), raw_data(message[:]))
	if handle == nil do return nil, strings.clone_from_cstring(cstring(raw_data(message[:])), context.temp_allocator)
	can := p.can_set_rfmon(handle)
	p.close(handle)
	if can == 0 do return nil, fmt.tprintf("Monitor mode not supported on %s", name)
	if can < 0 && can != -8 do return nil, fmt.tprintf("Monitor mode not supported on %s: %s", name, p.statustostr(can))
	// Without permission the Wi-Fi would be cut for nothing.
	if posix.access("/dev/bpf0", {.R_OK, .W_OK}) != .OK && posix.geteuid() != 0 {
		return nil, "Ice can’t record packets by itself, because that takes an administrator’s permission. It can as soon as its service runs."
	}
	NS.scoped_autoreleasepool()
	wlan_load()
	card := wifi_interface()
	if card == nil do return nil, "No Wi-Fi interface found"
	intrinsics.objc_send(nil, card, "disassociate")
	return new_clone(Capture_Radio{is_cut = true}), ""
}

capture_radio_tune :: proc(r: ^Capture_Radio, channel: int) -> (problem: string) {
	if r == nil do return "No Wi-Fi interface found"
	NS.scoped_autoreleasepool()
	card := wifi_interface()
	if card == nil do return "No Wi-Fi interface found"
	channels := intrinsics.objc_send(^NS.Object, card, "supportedWLANChannels")
	list := channels == nil ? nil : intrinsics.objc_send(^NS.Object, channels, "allObjects")
	count := list == nil ? 0 : intrinsics.objc_send(uint, list, "count")
	BAND_2 :: 1
	BAND_5 :: 2
	WIDTH_20 :: 1
	for i in 0 ..< count {
		each := intrinsics.objc_send(^NS.Object, list, "objectAtIndex:", i)
		if intrinsics.objc_send(int, each, "channelNumber") != channel do continue
		if intrinsics.objc_send(int, each, "channelBand") != (channel <= 14 ? BAND_2 : BAND_5) do continue
		if intrinsics.objc_send(int, each, "channelWidth") != WIDTH_20 do continue
		error: ^NS.Object
		if intrinsics.objc_send(NS.BOOL, card, "setWLANChannel:error:", each, &error) do return ""
		return fmt.tprintf("CoreWLAN channel error: %s", error_words(error))
	}
	return fmt.tprintf("Channel %d is not supported by this Wi-Fi adapter", channel)
}

// Off and on again makes macOS join its network.
capture_radio_close :: proc(r: ^Capture_Radio) -> (problem: string) {
	defer free(r)
	NS.scoped_autoreleasepool()
	card := wifi_interface()
	if card == nil do return "Could not power-cycle Wi-Fi: No Wi-Fi interface found"
	for is_on in ([2]NS.BOOL{false, true}) {
		error: ^NS.Object
		if !intrinsics.objc_send(NS.BOOL, card, "setPower:error:", is_on, &error) do problem = fmt.tprintf("Could not power-cycle Wi-Fi: %s", error_words(error))
	}
	return
}
