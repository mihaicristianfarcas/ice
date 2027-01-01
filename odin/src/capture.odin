package ice

import "base:runtime"
import "core:c"
import "core:fmt"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

// Records packets with libpcap or Npcap, on a network, or in monitor mode on one Wi-Fi channel or all of them in turn.
//
// Every recording is a run of its own, with a thread that alone reads from the card and closes it at the end. Monitor mode
// takes the computer off its Wi-Fi, so the end of a run always brings that back, however it came.

Capture_Network :: struct {
	name, words:                string,
	is_up, is_wifi, can_monitor: bool,
	is_loopback:                bool,
	address:                    string, // "" when it has none
}

// Records packets on a thread of its own. All three procedures are called from there. What they get is only there until they
// return, and none of them may call `capture_stop`.
Capture_Outlet :: struct {
	data:  rawptr,
	gives: proc(data: rawptr, packets: []Captured),
	tells: proc(data: rawptr, status: Capture_Status),
	// Whose connection that is, 0 when it isn't known. For systems that don't say it with the packet. It is asked for nearly
	// every packet, so it has to be quick. May be nil. The text is copied at once.
	knows: proc(data: rawptr, transport: Transport, local, remote: Address, local_port, remote_port: u16) -> (pid: i32, program: string),
}

CAPTURE_BYTES_MAX :: 65_535 // of a packet, when nobody says otherwise
CAPTURE_CHANNELS :: 13 // those every radio knows
@(private = "file")
DWELL :: 300 * time.Millisecond // on one channel
@(private = "file")
BATCH_PAUSE :: 50 * time.Millisecond // packets that come right after each other travel together
@(private = "file")
COUNT_PAUSE :: 1 * time.Second
@(private = "file")
WAIT_MAX :: 5 * time.Second // nothing should depend on somebody else waking this thread
@(private = "file")
BATCH_MAX :: 256
@(private = "file")
BATCH_BYTES_MAX :: 1024 * 1024
@(private = "file")
BUFFER :: 8 * 1024 * 1024
@(private = "file")
FILTER_MAX :: 8_192

// ── Where packets come from ──

Capture_Read :: enum u8 { Packet, None, Ended, Failed }

// A network card, or in the tests something that behaves like one. One thread uses it, except for `rings`.
Capture_Card :: struct {
	data:   rawptr,
	link:   i32,
	next:   proc(data: rawptr, packet: ^Captured) -> Capture_Read, // one that is there already. It is there until the next call
	waits:  proc(data: rawptr, longest: time.Duration) -> bool, // until something can be read (true), somebody rings, or that time is over
	rings:  proc(data: rawptr), // from any thread, until `frees`
	lost:   proc(data: rawptr) -> u64, // how many the system had to leave out
	tunes:  proc(data: rawptr, channel: int) -> (problem: string),
	wrong:  proc(data: rawptr) -> string, // what went wrong, after `Failed`
	closes: proc(data: rawptr) -> (problem: string), // by the thread that read. Brings the Wi-Fi back
	frees:  proc(data: rawptr),
}

Capture :: struct {
	card:    Capture_Card,
	outlet:  Capture_Outlet,
	status:  Capture_Status, // its texts are owned
	hops:    bool,
	thread:  ^thread.Thread,
	is_over: bool, // atomic
	untaken: u64, // atomic
	allocator: runtime.Allocator,
}

// Takes the card over, also when nothing comes of it.
capture_begin :: proc(card: Capture_Card, network: string, channel: int, hops: bool, outlet: Capture_Outlet) -> ^Capture {
	c := new(Capture)
	c.card, c.outlet, c.hops, c.allocator = card, outlet, hops, context.allocator
	c.status = {is_running = true, network = strings.clone(network), link = card.link, channel = channel}
	c.thread = thread.create_and_start_with_poly_data(c, capture_run)
	return c
}

// Returns when the last packets were handed over. From any thread but the recording's own. A recording that ended by itself
// needs it too. nil is fine.
capture_stop :: proc(c: ^Capture) {
	if c == nil do return
	context.allocator = c.allocator
	sync.atomic_store(&c.is_over, true)
	c.card.rings(c.card.data)
	thread.join(c.thread)
	thread.destroy(c.thread)
	c.card.frees(c.card.data)
	wire_free(&c.status)
	free(c)
}

// Counts packets that were handed over and then didn't get any further.
capture_lost :: proc(c: ^Capture, count: int) { sync.atomic_add(&c.untaken, u64(count)) }

@(private = "file")
capture_run :: proc(c: ^Capture) {
	context.allocator = c.allocator
	card, s := c.card, &c.status
	batch := make([dynamic]Captured, 0, BATCH_MAX)
	defer delete(batch)
	bytes, odd, channel := 0, 0, 0
	last_batch, last_count := time.tick_now(), time.tick_now()
	last_hop := time.Tick{}
	told := s.seen
	give :: proc(c: ^Capture, batch: ^[dynamic]Captured) {
		if len(batch) > 0 do c.outlet.gives(c.outlet.data, batch[:])
		clear(batch)
		free_all(context.temp_allocator) // the packets were in there
	}
	tell :: proc(c: ^Capture) { c.outlet.tells(c.outlet.data, c.status) }
	tell(c)

	reading: for !sync.atomic_load(&c.is_over) {
		if c.hops && time.tick_since(last_hop) >= DWELL {
			channel = channel % CAPTURE_CHANNELS + 1
			if card.tunes(card.data, channel) == "" && s.channel != channel {
				s.channel = channel
				tell(c)
			}
			last_hop = time.tick_now()
		}
		packet: Captured
		switch card.next(card.data, &packet) {
		case .Packet:
			odd = 0
			s.seen += 1
			packet_owner(c, &packet)
			packet.bytes = slice.clone(packet.bytes, context.temp_allocator)
			packet.network = strings.clone(packet.network, context.temp_allocator)
			append(&batch, packet)
			bytes += len(packet.bytes)
		case .None:
			// Something may still have to leave: the end of a burst, or how many there are by now.
			longest := WAIT_MAX
			if len(batch) > 0 do longest = min(longest, BATCH_PAUSE - time.tick_since(last_batch))
			if s.seen != told do longest = min(longest, COUNT_PAUSE - time.tick_since(last_count))
			if c.hops do longest = min(longest, DWELL - time.tick_since(last_hop))
			odd = longest > 0 && card.waits(card.data, longest) ? odd + 1 : 0
			// A card that says again and again that there is something when there is nothing would keep a core busy.
			if odd > 8 do time.sleep(BATCH_PAUSE)
		case .Ended: break reading
		case .Failed:
			capture_wrong(s, fmt.tprintf("Capture error: %s", card.wrong(card.data)))
			break reading
		}
		if len(batch) >= BATCH_MAX || bytes >= BATCH_BYTES_MAX || time.tick_since(last_batch) >= BATCH_PAUSE {
			give(c, &batch)
			bytes, last_batch = 0, time.tick_now()
		}
		if time.tick_since(last_count) >= COUNT_PAUSE {
			lost := card.lost(card.data) + sync.atomic_load(&c.untaken)
			last_count = time.tick_now()
			if s.seen != told || lost != s.lost {
				told, s.lost = s.seen, lost
				tell(c)
			}
		}
	}
	give(c, &batch)
	s.lost = card.lost(card.data) + sync.atomic_load(&c.untaken)
	if problem := card.closes(card.data); problem != "" && s.problem == "" do capture_wrong(s, problem)
	s.is_running, s.channel = false, 0
	tell(c)
	free_all(context.temp_allocator)
}

@(private = "file")
capture_wrong :: proc(s: ^Capture_Status, problem: string) {
	delete(s.problem)
	s.problem = strings.clone(problem)
}

// macOS writes it in front of the packet. Elsewhere the list of connections may know.
@(private = "file")
packet_owner :: proc(c: ^Capture, packet: ^Captured) {
	if packet.link != LINK_PKTAP && c.outlet.knows == nil do return
	l := packet_take_apart(packet.bytes, packet.link, false)
	defer packet_layers_free(&l)
	if p, ok := l.pktap.?; ok {
		packet.pid, packet.program = packet_pktap_program(p, packet.bytes)
		if packet.network == "" do packet.network = visible(string(part_bytes(packet.bytes, p.network)), 24)
		if packet.pid != 0 do return
	}
	e, ok := packet_ends(&l)
	if !ok || c.outlet.knows == nil do return
	program: string
	packet.pid, program = c.outlet.knows(c.outlet.data, e.transport, e.from, e.to, e.from_port, e.to_port)
	if packet.pid == 0 do packet.pid, program = c.outlet.knows(c.outlet.data, e.transport, e.to, e.from, e.to_port, e.from_port)
	packet.program = strings.clone(program, context.temp_allocator)
}

// ── Which networks there are ──

// What libpcap knows about one, and what the system adds: how it is called, and how far up in the list it belongs. It doesn't
// belong there at all with a rank below 0.
capture_networks :: proc(allocator := context.temp_allocator) -> []Capture_Network {
	p := pcap_library()
	if p == nil do return nil
	message: [256]u8
	devices: ^Pcap_Device
	if p.findalldevs(&devices, raw_data(message[:])) != 0 do return nil
	defer p.freealldevs(devices)
	Ranked :: struct { using network: Capture_Network, rank: int }
	list := make([dynamic]Ranked, context.temp_allocator)
	for d := devices; d != nil && len(list) < NETWORKS_LISTED; d = d.next {
		n := Ranked{network = {name = string(d.name)}}
		n.is_up = d.flags & PCAP_UP != 0 && d.flags & PCAP_CONNECTION != PCAP_DISCONNECTED
		n.is_loopback = d.flags & PCAP_LOOPBACK != 0
		if a, ok := capture_address(d); ok do n.address = address_text(a)
		n.rank = capture_rank(d, &n.network)
		if n.rank < 0 do continue
		if n.words == "" do n.words = n.is_loopback ? words_capital(THIS_COMPUTER) : n.name
		append(&list, n)
	}
	for extra, i in capture_extras() do append(&list, Ranked{extra, 2 + i})
	slice.sort_by(list[:], proc(a, b: Ranked) -> bool { return a.rank != b.rank ? a.rank < b.rank : a.name < b.name })
	networks := make([]Capture_Network, len(list), allocator)
	for n, i in list {
		networks[i] = n.network
		networks[i].name = strings.clone(n.name, allocator)
		networks[i].words = strings.clone(n.words, allocator)
		networks[i].address = strings.clone(n.address, allocator)
	}
	return networks
}
@(private = "file")
NETWORKS_LISTED :: 256

// Its address, the shorter kind if it has one.
capture_address :: proc(d: ^Pcap_Device) -> (found: Address, ok: bool) {
	INET6 :: 30 when ODIN_OS == .Darwin else 23 when ODIN_OS == .Windows else 10
	for a := d.addresses; a != nil; a = a.next {
		if a.address == nil do continue
		// The first two bytes are the family, and on a Mac the length and the family.
		b := cast([^]u8)a.address
		switch int(ODIN_OS == .Darwin ? b[1] : b[0]) {
		case 2: return address_v4(b[4], b[5], b[6], b[7]), true
		case INET6: if !ok do found, ok = address_v6((cast(^[16]u8)b[8:])^), true
		}
	}
	return
}

// ── Starting ──

@(private = "file")
NO_LIBRARY :: "Ice needs Npcap to record packets. It is free, and comes from npcap.com." when ODIN_OS == .Windows else "Ice needs libpcap to record packets, and it isn’t on this computer."
@(private = "file")
NO_PERMISSION :: "Ice can’t record packets by itself, because that takes an administrator’s permission. It can as soon as its service runs."

// The library looks up the names of computers in a filter, over the network, and that would tell somebody else what is being
// looked at. So they aren't given to it.
@(private = "file")
name_in_filter :: proc(filter: string) -> string {
	rest, before := filter, ""
	for word in strings.fields_iterator(&rest) {
		word := strings.trim(word, "()!&|")
		if word == "" do continue
		is_after_place := before == "host" || before == "src" || before == "dst" || before == "gateway"
		is_card := before == "ifname" || before == "on"
		before = word
		if is_card || strings.contains_any(word, "[:=<>/") do continue
		if _, is_address := address_parse(word); is_address do continue
		is_name := false
		for c in word do if c != '.' && (c < '0' || c > '9') do is_name = true
		if !is_name do continue
		if strings.contains_rune(word, '.') do return word
		switch word {
		case "host", "net", "port", "portrange", "src", "dst", "and", "or", "not", "gateway", "addr1", "addr2", "addr3", "addr4", "ra", "ta":
		case: if is_after_place do return word
		}
	}
	return ""
}

// What is wrong with a filter for a recording, mostly in the library's words, "" for nothing. Lives as long as the call from
// outside.
capture_filter_problem :: proc(filter: string, is_monitor := false) -> string {
	text := strings.trim_space(filter)
	if text == "" do return ""
	if len(text) > FILTER_MAX do return "This filter is too long"
	if name := name_in_filter(text); name != "" {
		return fmt.tprintf("Write an address instead of %s. Ice doesn’t look up names, because that would tell somebody else.", visible(name, 60))
	}
	p := pcap_library()
	if p == nil do return "" // nobody can say, and a recording doesn’t begin without it anyway
	handle := p.open_dead(is_monitor ? LINK_RADIOTAP : LINK_ETHERNET, CAPTURE_BYTES_MAX)
	if handle == nil do return ""
	defer p.close(handle)
	program: Pcap_Program
	if p.compile(handle, &program, strings.clone_to_cstring(text, context.temp_allocator), 1, PCAP_NO_MASK) != 0 {
		return strings.clone_from_cstring(p.geterr(handle), context.temp_allocator)
	}
	p.freecode(&program)
	return ""
}

// Opening takes a moment, and with monitor mode some seconds, so not on the main thread. When it doesn't work, `problem` says
// why, and lives as long as the call from outside.
capture_start :: proc(config: Capture_Config, outlet: Capture_Outlet) -> (capture: ^Capture, problem: string) {
	p := pcap_library()
	if p == nil do return nil, NO_LIBRARY
	networks := capture_networks()
	name := config.network != "" ? config.network : capture_preferred(networks)
	network: Capture_Network
	for n in networks do if n.name == name do network = n
	// The system would take other things for a network too, so only one from the list is.
	if network.name == "" do return nil, name == "" ? "There is no network to record." : fmt.tprintf("There is no network called %s.", visible(name, 60))
	if config.is_monitor && !network.can_monitor do return nil, capture_no_monitor(network)
	if config.channel < 0 || config.channel > 177 do return nil, fmt.tprintf("There is no Wi-Fi channel %d.", config.channel)
	if wrong := capture_filter_problem(config.filter, config.is_monitor); wrong != "" do return nil, fmt.tprintf("Invalid BPF filter: %s", wrong)

	live := new(Live_Card)
	live.pcap = p
	defer if capture == nil do live_free(live)
	if config.is_monitor {
		if live.radio, problem = capture_radio_open(network.name); problem != "" do return
	}
	live.handle, problem = live_open(p, network.name, config)
	if problem == "" {
		ok: bool
		live.bell, ok = capture_bell_make(p, live.handle)
		if !ok do problem = fmt.tprintf("Can’t wait for packets on %s", network.name)
	}
	if problem == "" && config.is_monitor && config.channel != 0 do problem = capture_radio_tune(live.radio, config.channel)
	if problem != "" {
		live_close(live)
		return nil, problem
	}
	live.link = p.datalink(live.handle)
	card := Capture_Card {
		data   = live,
		link   = live.link,
		next   = live_next,
		waits  = proc(data: rawptr, longest: time.Duration) -> bool { return capture_bell_wait((^Live_Card)(data).bell, longest) },
		rings  = proc(data: rawptr) { capture_bell_ring((^Live_Card)(data).bell) },
		lost   = live_lost,
		tunes  = proc(data: rawptr, channel: int) -> string { return capture_radio_tune((^Live_Card)(data).radio, channel) },
		wrong  = proc(data: rawptr) -> string {
			l := (^Live_Card)(data)
			return strings.clone_from_cstring(l.pcap.geterr(l.handle), context.temp_allocator)
		},
		closes = live_close,
		frees  = live_free,
	}
	return capture_begin(card, network.name, config.is_monitor ? config.channel : 0, config.is_monitor && config.channel == 0, outlet), ""
}

@(private = "file")
Live_Card :: struct {
	pcap:   ^Pcap,
	handle: rawptr,
	link:   i32,
	lost:   u64,
	bell:   ^Capture_Bell,
	radio:  ^Capture_Radio,
	names:  map[u32]string, // of networks, by the system's number for them
}

// `handle` is only there without a `problem`.
@(private = "file")
live_open :: proc(p: ^Pcap, name: string, config: Capture_Config) -> (handle: rawptr, problem: string) {
	// A Mac says whose a packet is only on this network in front of the real one. Not every version has it.
	when ODIN_OS == .Darwin do if !config.is_monitor && !config.is_promiscuous && !strings.has_prefix(name, "pktap") {
		handle, problem = live_open_one(p, strings.concatenate({"pktap,", name}, context.temp_allocator), config)
		if problem == "" do return
	}
	return live_open_one(p, name, config)
}

@(private = "file")
live_open_one :: proc(p: ^Pcap, name: string, config: Capture_Config) -> (opened: rawptr, problem: string) {
	message: [256]u8
	handle := p.create(strings.clone_to_cstring(name, context.temp_allocator), raw_data(message[:]))
	if handle == nil do return nil, strings.clone_from_cstring(cstring(raw_data(message[:])), context.temp_allocator)
	defer if problem != "" do p.close(handle)
	said :: proc(p: ^Pcap, handle: rawptr) -> string { return strings.clone_from_cstring(p.geterr(handle), context.temp_allocator) }

	when ODIN_OS == .Darwin do if config.is_monitor {
		if status := p.set_rfmon(handle, 1); status != 0 do return nil, fmt.tprintf("Monitor mode not supported on %s: %s", name, p.statustostr(status))
	}
	p.set_promisc(handle, c.int(config.is_promiscuous))
	// Linux keeps room for the largest packet there can be for every single one of them when it hands them over at once, and then
	// a hundred fill the buffer. When they may gather for a moment, thousands fit.
	p.set_immediate_mode(handle, ODIN_OS == .Linux ? 0 : 1)
	p.set_snaplen(handle, c.int(config.bytes_max > 0 ? clamp(config.bytes_max, 64, CAPTURE_BYTES_MAX) : CAPTURE_BYTES_MAX))
	p.set_buffer_size(handle, BUFFER)
	p.set_timeout(handle, ODIN_OS == .Linux ? 50 : 250) // for how long they gather. Elsewhere it is only for a read that waits, and none does
	NOT_ALLOWED :: -8
	PROMISCUOUS_NOT_ALLOWED :: -11
	switch status := p.activate(handle); status {
	case NOT_ALLOWED, PROMISCUOUS_NOT_ALLOWED: return nil, NO_PERMISSION
	case min(c.int) ..= -1: return nil, fmt.tprintf("Cannot activate capture on %s: %s (%s)", name, p.statustostr(status), said(p, handle))
	}
	if config.is_monitor && p.datalink(handle) != LINK_RADIOTAP && p.set_datalink(handle, LINK_RADIOTAP) != 0 {
		return nil, fmt.tprintf("Link type %d unavailable on %s: %s", LINK_RADIOTAP, name, said(p, handle))
	}
	// The newer kind of header says which network each packet was on. An older library doesn't have it.
	when ODIN_OS == .Linux do if name == "any" do p.set_datalink(handle, LINK_COOKED2)
	if filter := strings.trim_space(config.filter); filter != "" {
		if wrong := pcap_filter(p, handle, filter); wrong != "" do return nil, fmt.tprintf("Invalid BPF filter: %s", wrong)
	}
	// A read that waits would have to come back every now and then to see whether it should stop.
	if p.setnonblock(handle, 1, raw_data(message[:])) != 0 do return nil, fmt.tprintf("Cannot read from %s: %s", name, cstring(raw_data(message[:])))
	return handle, ""
}

@(private = "file")
live_next :: proc(data: rawptr, packet: ^Captured) -> Capture_Read {
	l := (^Live_Card)(data)
	header: ^Pcap_Header
	bytes: [^]u8
	for {
		switch l.pcap.next_ex(l.handle, &header, &bytes) {
		case 1:
			if header.captured == 0 || bytes == nil do continue
			packet^ = {at = pcap_moment(header), size = int(header.length), link = l.link, bytes = bytes[:header.captured]}
			if l.link == LINK_COOKED2 do packet.network = network_called(l, packet.bytes)
			return .Packet
		case 0: return .None
		case -2: return .Ended
		case: return .Failed
		}
	}
}

@(private = "file")
network_called :: proc(l: ^Live_Card, bytes: []u8) -> string {
	if len(bytes) < 8 do return ""
	index := u32(bytes[4]) << 24 | u32(bytes[5]) << 16 | u32(bytes[6]) << 8 | u32(bytes[7])
	name, is_known := l.names[index]
	if !is_known && len(l.names) < NETWORKS_LISTED {
		name = strings.clone(capture_network_called(index))
		l.names[index] = name
	}
	return name
}

@(private = "file")
live_lost :: proc(data: rawptr) -> u64 {
	l := (^Live_Card)(data)
	counts: Pcap_Counts
	if l.pcap.stats(l.handle, &counts) == 0 do l.lost = u64(counts.dropped) + u64(counts.dropped_by_card)
	return l.lost
}

// The bell stays until `live_free`, because somebody can still ring.
@(private = "file")
live_close :: proc(data: rawptr) -> (problem: string) {
	l := (^Live_Card)(data)
	if l.handle != nil do l.pcap.close(l.handle)
	l.handle = nil
	if l.radio != nil do problem = capture_radio_close(l.radio)
	l.radio = nil
	return
}

@(private = "file")
live_free :: proc(data: rawptr) {
	l := (^Live_Card)(data)
	capture_bell_free(l.bell)
	for _, name in l.names do delete(name)
	delete(l.names)
	free(l)
}

// ── What to record for one connection ──

// The end that stays the same from one connection to the next.
capture_service_port :: proc(f: ^Flow) -> u16 { return f.is_inbound ? f.local_port : f.remote_port }

// More than any site hands out, and little enough for the kernel.
@(private = "file")
ADDRESSES_MAX :: 24

// Which packets a recording from the page of a connection is about, as a filter for `capture_start`.
//
// An open connection is known down to its port on this computer. One that is over has no packets left, so it is about what goes
// to the same place next, and that is often another address of the same name, or HTTP/3 instead of TCP. `others` are the
// connections in memory. Nobody is asked for more addresses. Lives as long as the call from outside.
capture_filter_for :: proc(f: ^Flow, others: []^Flow) -> string {
	port := capture_service_port(f)
	if f.remote == {} do return port > 0 ? fmt.tprintf("port %d", port) : ""
	if f.state == .Active && f.local_port > 0 && f.remote_port > 0 {
		return fmt.tprintf("%s and host %s and port %d and port %d", f.transport == .UDP ? "udp" : "tcp", address_text(f.remote), f.remote_port, f.local_port)
	}
	addresses := make([dynamic]Address, context.temp_allocator)
	append(&addresses, f.remote)
	if f.host != "" do for o in others {
		if len(addresses) == ADDRESSES_MAX do break
		if o.host == f.host && o.remote != {} && !slice.contains(addresses[:], o.remote) do append(&addresses, o.remote)
	}
	b := strings.builder_make(context.temp_allocator)
	if len(addresses) > 1 do strings.write_byte(&b, '(')
	for a, i in addresses do fmt.sbprintf(&b, "%shost %s", i > 0 ? " or " : "", address_text(a))
	if len(addresses) > 1 do strings.write_byte(&b, ')')
	if port > 0 do fmt.sbprintf(&b, " and port %d", port)
	return strings.to_string(b)
}
