package ice

import "core:c"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/posix"

// Linux: the first packets of every connection, from the kernel's firewall (firewall_rules_linux.odin), over netlink.
//
// The order in one turn matters. Copies are read before the queue, so that the answer of a name server is known before the
// connection it leads to is decided about. How much moved, and that a connection is over, comes from the kernel's list of
// sockets for TCP, which counts what was said, and from its list of connections for UDP, which counts packets.
//
// Seen are the connections of programs on this computer, whatever way they take: a VPN's own packets and what goes through
// it. What is only passed on, for a container with a network of its own or another computer, belongs to none of its
// programs, and is left alone.

@(private = "file")
Linux_Key :: struct { local, remote: Address, local_port, remote_port: u16, transport: Transport }

@(private = "file")
Linux_Flow :: struct {
	key:        Linux_Key,
	first:      u32, // TCP's own number for the first byte that is sent
	first_back: u32, // the same for what comes back, only from name servers
	is_inbound: bool,
	is_paused:  bool,
	is_read:    bool,
	was_open:   bool,
	held:       [dynamic]u32, // packets that wait in the kernel's queue
	look:       int, // the last one it was in
}

@(private = "file")
Linux_Device :: struct { name: string, is_vpn: bool }

@(private = "file")
Linux_Asker :: struct { app: u64, at: Moment }

@(private = "file")
Linux_Filter :: struct {
	host:      ^Filter_Host,
	wakes:     [2]posix.FD, // a pipe
	queue:     posix.FD, // packets that wait
	copies:    posix.FD, // packets that don't
	tracks:    posix.FD, // for requests about the kernel's list of connections
	ends_tcp:  posix.FD, // sockets that are gone
	ends_udp:  posix.FD, // connections the kernel has forgotten
	changes:   posix.FD, // of the firewall
	catchers:  [2]posix.FD, // where connections arrive that are read, IPv4 and IPv6
	ports:     [2]u16,
	owners:    Owners,
	buffer:    []u8,
	setup:     Firewall_Setup,
	flows:     map[u64]Linux_Flow,
	by_key:    map[Linux_Key]u64,
	refused:   Recent(Linux_Key, f64), // blocked just now. Each datagram would be news again otherwise
	askers:    Recent(u16, Linux_Asker), // who asked a name server, by its port
	devices:   map[u32]Linux_Device,
	readings:  [dynamic]^Reading_Policy, // whoever reads along still has the older ones
	reading_of: ^Relay, // the one these belong to
	look:      int,
	look_at:   f64, // when the next one is due
	has_missed: bool, // the kernel had more than Ice could read
	only_looks: bool, // there is no firewall to ask
	counts_were_off: bool,
	reload_at: f64,
}

@(private = "file")
LOOK_OFTEN :: 1.0
@(private = "file")
LOOK_SELDOM :: 5.0
@(private = "file")
REFUSED_HOLDS :: 30.0
@(private = "file")
PACKETS_A_TURN :: 256
@(private = "file")
UDP_HEADER :: 8
@(private = "file")
COUNTS_FILE :: "/proc/sys/net/netfilter/nf_conntrack_acct"

@(private = "file")
COUNTS_NOTE :: "/run/ice-odin/counts-were-off"

// After a service that didn't end by itself.
service_clean :: proc() {
	firewall_remove()
	if os.exists(COUNTS_NOTE) { _ = os.write_entire_file(COUNTS_FILE, "0"); os.remove(COUNTS_NOTE) }
}

system_filter :: proc() -> System_Filter {
	return {
		opens   = linux_opens,
		waits   = linux_waits,
		wakes   = proc(h: ^Filter_Host) {
			s := cast(^Linux_Filter)sync.atomic_load(&h.state)
			if s == nil do return
			byte := [1]u8{1}
			posix.write(s.wakes[1], raw_data(byte[:]), 1)
		},
		changes = linux_changes,
		resumes = linux_resumes,
		lets_go = proc(h: ^Filter_Host, id: u64) {
			s := cast(^Linux_Filter)h.state
			if f, ok := &s.flows[id]; ok do let_go(s, f)
		},
		cuts    = proc(h: ^Filter_Host, id: u64) {
			s := cast(^Linux_Filter)h.state
			f, ok := &s.flows[id]
			if !ok do return
			for packet in f.held do verdict(s, packet, false)
			clear(&f.held)
			cut(s, f.key, f.is_inbound, f.was_open)
			forget(s, id)
		},
		closes  = linux_closes,
	}
}

// ── Beginning and end ──

@(private = "file")
linux_opens :: proc(h: ^Filter_Host) -> (can: Abilities, problem: string) {
	s := new(Linux_Filter)
	s.host = h
	posix.pipe(&s.wakes)
	for w in s.wakes { posix.fcntl(w, .SETFD, i32(posix.FD_CLOEXEC)); posix.fcntl(w, .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK}) }
	s.buffer = make([]u8, 256 * 1024)
	s.refused.limit, s.askers.limit = 4_096, 1_024
	s.catchers = {-1, -1}
	s.owners = owners_make()
	TCP_4_ENDS, TCP_6_ENDS :: 1, 3
	s.ends_tcp = netlink_open(NETLINK_SOCK_DIAG, TCP_4_ENDS, TCP_6_ENDS)
	TRACK_ENDS, RULES :: 3, 7
	s.tracks, s.ends_udp, s.changes = netlink_open(NETLINK_NETFILTER), netlink_open(NETLINK_NETFILTER, TRACK_ENDS), netlink_open(NETLINK_NETFILTER, RULES)
	sync.atomic_store(&h.state, s)

	can = {.Capture, .Amounts}
	text, err := os.read_entire_file(COUNTS_FILE, context.temp_allocator)
	s.counts_were_off = err == nil && strings.trim_space(string(text)) == "0"
	s.copies = copies_open(s)
	s.queue = queue_open(s)
	s.setup = {kind = .Copies}
	problem = s.copies == -1 || s.queue == -1 ? "This kernel doesn’t hand packets to programs (nf_queue and nf_log), so Ice can only look at the list of connections." : firewall_load(s.setup)
	// The rules may have switched them on. If the service crashes, whoever cleans up knows that they were off.
	if s.counts_were_off do _ = os.write_entire_file(COUNTS_NOTE, "")
	if problem != "" {
		s.only_looks, s.setup = true, {}
	} else {
		can |= {.Block, .Block_Sites, .Ask_First, .Names, .Read}
		drain(s, s.changes)
	}
	// What is open already.
	look_around(s, true)
	return
}

@(private = "file")
linux_closes :: proc(h: ^Filter_Host) {
	s := cast(^Linux_Filter)h.state
	if !s.only_looks {
		firewall_remove()
		// Packets that were on their way to Ice go on. With the queue they would be gone.
		for i := 0; i < 10_000; i += 1 {
			rest := netlink_receive(s.queue, s.buffer, false)
			if rest == nil do break
			for m in nl_next(&rest) do if p, ok := queue_packet_parse(m.body); ok do verdict(s, p.id, true)
		}
		if s.counts_were_off { _ = os.write_entire_file(COUNTS_FILE, "0"); os.remove(COUNTS_NOTE) }
	}
	for fd in ([?]posix.FD{s.wakes[0], s.wakes[1], s.queue, s.copies, s.tracks, s.ends_tcp, s.ends_udp, s.changes, s.catchers[0], s.catchers[1]}) do if fd != -1 do posix.close(fd)
	owners_free(&s.owners)
	for _, &f in s.flows do delete(f.held)
	delete(s.flows)
	delete(s.by_key)
	recent_free(&s.refused)
	recent_free(&s.askers)
	for _, d in s.devices do delete(d.name)
	delete(s.devices)
	readings_free(s)
	delete(s.readings)
	delete(s.buffer)
	free(s)
}

@(private = "file")
netfilter_ask :: proc(s: ^Linux_Filter, fd: posix.FD, part, kind, resource: u16, attribute: u16, value: []u8) -> bool {
	b := make([dynamic]u8, context.temp_allocator)
	start := nl_begin_netfilter(&b, part, kind, NL_ACK, resource = resource)
	nl_put(&b, attribute, value)
	nl_end(&b, start)
	return netlink_request(fd, b[:], s.buffer) == 0
}

@(private = "file")
BIGGER_ROOM :: 33 // SO_RCVBUFFORCE: more than an ordinary program may have, for a moment with many connections

@(private = "file")
queue_open :: proc(s: ^Linux_Filter) -> posix.FD {
	fd := netlink_open(NETLINK_NETFILTER)
	if fd == -1 do return -1
	CONFIG, BIND :: 2, 1
	COMMAND, COPY, LONGEST, WHICH, FLAGS :: 1, 2, 3, 4, 5
	ask :: proc(s: ^Linux_Filter, fd: posix.FD, attribute: u16, value: ..u8) -> bool { return netfilter_ask(s, fd, NF_QUEUE, CONFIG, FILTER_QUEUE, attribute, value) }
	if !ask(s, fd, COMMAND, BIND, 0, 0, 0) || !ask(s, fd, COPY, 0, 0, 0xff, 0xff, 2) { posix.close(fd); return -1 }
	ask(s, fd, LONGEST, 0, 0, 16, 0)
	// When the queue is full, packets pass. They come with their connection and user, and large ones aren't cut up first.
	OPENS_WHEN_FULL, WITH_TRACK, WHOLE, WITH_USER :: 1, 2, 4, 8
	b := make([dynamic]u8, context.temp_allocator)
	start := nl_begin_netfilter(&b, NF_QUEUE, CONFIG, NL_ACK, resource = FILTER_QUEUE)
	nl_put_u32(&b, FLAGS, OPENS_WHEN_FULL | WITH_TRACK | WHOLE | WITH_USER)
	nl_put_u32(&b, WHICH, OPENS_WHEN_FULL | WITH_TRACK | WHOLE | WITH_USER)
	nl_end(&b, start)
	netlink_request(fd, b[:], s.buffer)
	netlink_option(fd, i32(posix.SOL_SOCKET), BIGGER_ROOM, 8 * 1024 * 1024)
	NO_ENOBUFS :: 5
	netlink_option(fd, SOL_NETLINK, NO_ENOBUFS, 1)
	return fd
}

@(private = "file")
copies_open :: proc(s: ^Linux_Filter) -> posix.FD {
	fd := netlink_open(NETLINK_NETFILTER)
	if fd == -1 do return -1
	CONFIG, BIND :: 1, 1
	COMMAND, COPY, THRESHOLD :: 1, 2, 5
	for group in ([2]u16{FILTER_QUEUE, NAMES_GROUP}) {
		if !netfilter_ask(s, fd, NF_LOG, CONFIG, group, COMMAND, {BIND}) || !netfilter_ask(s, fd, NF_LOG, CONFIG, group, COPY, {0, 0, u8(PACKET_COPY >> 8), u8(PACKET_COPY & 0xff), 2, 0}) { posix.close(fd); return -1 }
		// Each one at once. The kernel would keep them for up to a second.
		netfilter_ask(s, fd, NF_LOG, CONFIG, group, THRESHOLD, {0, 0, 0, 1})
	}
	netlink_option(fd, i32(posix.SOL_SOCKET), BIGGER_ROOM, 8 * 1024 * 1024)
	return fd
}

@(private = "file")
drain :: proc(s: ^Linux_Filter, fd: posix.FD) { for fd != -1 && netlink_receive(fd, s.buffer, false) != nil {} }

// ── One turn ──

@(private = "file")
linux_waits :: proc(h: ^Filter_Host, seconds: f64) {
	s := cast(^Linux_Filter)h.state
	at := host_clock()
	wait := seconds
	// Nothing says that bytes have moved, so while connections are open the kernel's counts are looked at again and again.
	if len(s.flows) > 0 || s.only_looks {
		if s.look_at == 0 do s.look_at = at + (h.is_watched ? LOOK_OFTEN : LOOK_SELDOM)
		until := max(0, s.look_at - at)
		wait = wait < 0 ? until : min(wait, until)
	}
	if s.reload_at > 0 do wait = wait < 0 ? max(0, s.reload_at - at) : min(wait, max(0, s.reload_at - at))
	fds := [?]posix.pollfd{{fd = s.wakes[0]}, {fd = s.copies}, {fd = s.queue}, {fd = s.ends_tcp}, {fd = s.ends_udp}, {fd = s.changes}, {fd = s.catchers[0]}, {fd = s.catchers[1]}}
	for &p in fds do p.events = {.IN}
	posix.poll(raw_data(fds[:]), len(fds), wait < 0 ? -1 : c.int(min(wait * 1_000 + 0.999, 60_000)))
	if fds[0].revents != {} {
		bytes: [256]u8
		for posix.read(s.wakes[0], raw_data(bytes[:]), len(bytes)) == len(bytes) {}
	}
	// Always both, and the copies first: an answer that has only just come decides about the connection behind it.
	read_copies(s)
	if fds[2].revents != {} do for _ in 0 ..< PACKETS_A_TURN {
		rest := netlink_receive(s.queue, s.buffer, false)
		if rest == nil do break
		for m in nl_next(&rest) do if m.kind == NF_QUEUE << 8 do if p, ok := queue_packet_parse(m.body); ok do packet_waits(s, p)
	}
	if fds[6].revents != {} do catch_one(s, 0)
	if fds[7].revents != {} do catch_one(s, 1)
	if fds[3].revents != {} do read_ends_tcp(s)
	if fds[4].revents != {} do read_ends_udp(s)
	if fds[5].revents != {} do read_changes(s)
	at = host_clock()
	if s.reload_at > 0 && at >= s.reload_at {
		s.reload_at = 0
		firewall_load(s.setup)
		drain(s, s.changes)
	}
	if s.look_at > 0 && at >= s.look_at {
		s.look_at = 0
		look_around(s, false)
	}
}

@(private = "file")
read_copies :: proc(s: ^Linux_Filter) {
	if s.copies == -1 do return
	for _ in 0 ..< PACKETS_A_TURN {
		rest := netlink_receive(s.copies, s.buffer, false, &s.has_missed)
		if rest == nil do break
		for m in nl_next(&rest) do if m.kind == NF_LOG << 8 {
			p, group := log_packet_parse(m.body) or_continue
			if group == NAMES_GROUP do name_packet(s, p)
			else do packet_copied(s, p)
		}
	}
}

// ── Packets ──

@(private = "file")
key_of :: proc(p: ^Ip_Packet, is_out: bool) -> Linux_Key {
	t: Transport = p.protocol == IP_TCP ? .TCP : .UDP
	return is_out ? {p.from, p.to, p.from_port, p.to_port, t} : {p.to, p.from, p.to_port, p.from_port, t}
}

// What to do with a packet that waits. `mark` 0 leaves its connection's as it is.
@(private = "file")
verdict :: proc(s: ^Linux_Filter, packet: u32, passes: bool, mark: u32 = 0) {
	b := make([dynamic]u8, context.temp_allocator)
	SAY, HEAD, TRACK, TRACK_MARK, TRACK_MASK :: 1, 2, 11, 8, 21
	start := nl_begin_netfilter(&b, NF_QUEUE, SAY, 0, resource = FILTER_QUEUE)
	nl_put(&b, HEAD, {0, 0, 0, passes ? 1 : 0, u8(packet >> 24), u8(packet >> 16), u8(packet >> 8), u8(packet)})
	if mark != 0 {
		nest := nl_begin_nest(&b, TRACK)
		nl_put_u32(&b, TRACK_MARK, mark)
		nl_put_u32(&b, TRACK_MASK, MARK_STATE)
		nl_end_nest(&b, nest)
	}
	nl_end(&b, start)
	posix.send(s.queue, raw_data(b[:]), len(b), {})
}

@(private = "file")
let_go :: proc(s: ^Linux_Filter, f: ^Linux_Flow, mark: u32 = 0) {
	for packet in f.held do verdict(s, packet, true, mark)
	clear(&f.held)
}

@(private = "file")
packet_copied :: proc(s: ^Linux_Filter, shown: Shown_Packet) {
	p, ok := ip_packet_parse(shown.bytes)
	if !ok do return
	is_out := shown.hook == HOOK_OUT
	key := key_of(&p, is_out)
	id, is_known := s.by_key[key]
	if key.transport == .TCP && !p.is_syn && !is_known do return
	if key.transport == .TCP && p.is_syn && is_known {
		if s.flows[id].first == p.sequence do return // the same one again
		close_flow(s, id)
		is_known = false
	}
	if !is_known {
		id = flow_id_new()
		begin(s, id, key, &p, shown, !is_out)
	}
	if len(p.body) == 0 || id not_in s.flows do return
	f := &s.flows[id]
	filter_sent(s.host.filter, id, p.body, key.transport == .TCP ? sent_before(f, &p) : 0, host_clock(), now_moment())
}

// How many bytes were sent before this. The beginning itself counts as one.
@(private = "file")
sent_before :: proc(f: ^Linux_Flow, p: ^Ip_Packet) -> int { return p.is_syn ? 0 : int(p.sequence - f.first - 1) }

@(private = "file")
packet_waits :: proc(s: ^Linux_Filter, shown: Shown_Packet) {
	p, ok := ip_packet_parse(shown.bytes)
	if !ok { verdict(s, shown.id, true, MARK_PASSED); return }
	is_out := shown.hook == HOOK_OUT
	key := key_of(&p, is_out)
	at := host_clock()
	id, is_known := s.by_key[key]
	if key.transport == .TCP {
		if p.is_syn && !p.is_ack {
			if is_known {
				f := &s.flows[id]
				if f.first == p.sequence {
					// Sent again because nothing came back. While the question is open, one of them waits, and that is enough.
					verdict(s, shown.id, !f.is_paused, f.is_paused ? 0 : f.is_read ? MARK_READ : MARK_LOOKS)
					return
				}
				close_flow(s, id)
				is_known = false
			}
		} else if !is_known {
			verdict(s, shown.id, true, MARK_PASSED)
			return
		}
	}
	if !is_known {
		if until := recent_get(&s.refused, key); until != nil {
			if until^ > at { verdict(s, shown.id, true, MARK_BLOCKED); return }
			recent_remove(&s.refused, key)
		}
		id = flow_id_new()
		opened, is_read := begin(s, id, key, &p, shown, !is_out)
		switch opened {
		case .Drop:
			// It goes on as far as the next chain, which refuses it, so the app hears of it at once.
			verdict(s, shown.id, true, MARK_BLOCKED)
			return
		case .Allow:
			verdict(s, shown.id, true, is_read ? MARK_READ : MARK_PASSED)
			return
		case .Pause:
			f := &s.flows[id]
			f.is_paused = true
			append(&f.held, shown.id)
			return
		case .Look:
			if len(p.body) == 0 { verdict(s, shown.id, true, is_read ? MARK_READ : 0); return }
		}
	}
	f := &s.flows[id]
	if len(p.body) == 0 { verdict(s, shown.id, true); return }
	switch filter_sent(s.host.filter, id, p.body, key.transport == .TCP ? sent_before(f, &p) : 0, at, now_moment()) {
	case .Allow:
		let_go(s, f, MARK_PASSED)
		verdict(s, shown.id, true, MARK_PASSED)
	case .Pass:
		let_go(s, f)
		verdict(s, shown.id, true, f.is_read && p.is_syn ? MARK_READ : 0)
	case .Hold:
		append(&f.held, shown.id)
	case .Drop:
		for packet in f.held do verdict(s, packet, false)
		clear(&f.held)
		if key.transport == .TCP {
			verdict(s, shown.id, false, MARK_BLOCKED)
			cut(s, key, f.is_inbound, false)
		} else {
			verdict(s, shown.id, true, MARK_BLOCKED)
			refuse(s, key)
		}
		forget(s, id)
	}
}

// Tells the filter about a new connection, and keeps it unless it is dropped.
@(private = "file")
begin :: proc(s: ^Linux_Filter, id: u64, key: Linux_Key, p: ^Ip_Packet, shown: Shown_Packet, is_inbound: bool) -> (verdict: Open_Verdict, is_read: bool) {
	device := device_of(s, shown.device)
	start := Filter_Start {
		id = id, local = key.local, remote = key.remote, local_port = key.local_port, remote_port = key.remote_port,
		transport = key.transport, is_inbound = is_inbound, network = device.name, is_vpn = device.is_vpn,
		program = owners_find(&s.owners, key.transport, key.local, key.remote, key.local_port, key.remote_port, shown.user),
	}
	verdict, is_read = filter_open(s.host.filter, start, host_clock(), now_moment())
	if verdict == .Drop { refuse(s, key); return }
	s.flows[id] = {key = key, first = p.sequence, is_inbound = is_inbound, is_read = is_read, look = s.look}
	s.by_key[key] = id
	return
}

@(private = "file")
refuse :: proc(s: ^Linux_Filter, key: Linux_Key) {
	if known := recent_get(&s.refused, key); known != nil do known^ = host_clock() + REFUSED_HOLDS
	else do recent_add(&s.refused, key, host_clock() + REFUSED_HOLDS)
}

@(private = "file")
linux_resumes :: proc(h: ^Filter_Host, id: u64, verdict_: Open_Verdict, is_read: bool) {
	s := cast(^Linux_Filter)h.state
	f, ok := &s.flows[id]
	if !ok do return
	f.is_paused, f.is_read = false, is_read
	#partial switch verdict_ {
	case .Drop:
		let_go(s, f, MARK_BLOCKED)
		forget(s, id)
	case .Look: let_go(s, f, is_read ? MARK_READ : MARK_LOOKS)
	case: let_go(s, f, is_read ? MARK_READ : MARK_PASSED)
	}
}

// ── Names ──

@(private = "file")
name_packet :: proc(s: ^Linux_Filter, shown: Shown_Packet) {
	p, ok := ip_packet_parse(shown.bytes)
	if !ok do return
	now := now_moment()
	if shown.hook == HOOK_OUT {
		// Who asks is only sure while the question leaves. Most programs ask a name server on this computer, which then asks
		// the real one, and only this says for whom.
		program := owners_find(&s.owners, .UDP, p.from, p.to, p.from_port, p.to_port, shown.user)
		asker := Linux_Asker{lookup_app(program), now}
		if known := recent_get(&s.askers, p.from_port); known != nil do known^ = asker
		else do recent_add(&s.askers, p.from_port, asker)
		return
	}
	key := key_of(&p, false)
	if id, is_known := s.by_key[key]; is_known {
		f := &s.flows[id]
		if key.transport == .TCP {
			if p.is_syn { f.first_back = p.sequence; return }
			if len(p.body) == 0 do return
			filter_received(s.host.filter, id, p.body, int(p.sequence - f.first_back - 1), now)
		} else {
			filter_received(s.host.filter, id, p.body, 0, now)
		}
		return
	}
	if key.transport == .TCP do return
	asker: Linux_Asker
	if known := recent_get(&s.askers, p.to_port); known != nil do asker = known^
	filter_heard(s.host.filter, p.body, p.from, asker.at, now, asker.app)
}

// ── Reading along ──

// A connection that was to be read arrives here instead of at its server.
@(private = "file")
catch_one :: proc(s: ^Linux_Filter, which: int) {
	for _ in 0 ..< 64 {
		from: posix.sockaddr_storage
		size := posix.socklen_t(size_of(from))
		fd := posix.accept(s.catchers[which], cast(^posix.sockaddr)&from, &size)
		if fd == -1 do return
		posix.fcntl(fd, .SETFD, i32(posix.FD_CLOEXEC))
		to: posix.sockaddr_storage
		size = size_of(to)
		ORIGINAL_DST, SOL_IPV6 :: 80, 41
		level := which == 0 ? i32(posix.IPPROTO_IP) : SOL_IPV6
		if posix.getsockopt(fd, level, posix.Sock_Option(ORIGINAL_DST), &to, &size) != .OK { posix.close(fd); continue }
		local, local_port := address_of_socket(&from)
		remote, remote_port := address_of_socket(&to)
		id, is_known := s.by_key[Linux_Key{local, remote, local_port, remote_port, .TCP}]
		// Somebody who connects here directly wants nothing that Ice knows of.
		if !is_known || !s.flows[id].is_read || s.host.relay == nil { posix.close(fd); continue }
		flow := s.host.filter.tracked[id]
		host := flow != nil ? filter_name_of(s.host.filter, id) : ""
		server := net.Endpoint{port = int(remote_port)}
		if remote.is_v6 do server.address = transmute(net.IP6_Address)remote.bytes
		else do server.address = net.IP4_Address{remote.bytes[0], remote.bytes[1], remote.bytes[2], remote.bytes[3]}
		relay_take(s.host.relay, {
			flow = id, client = net.TCP_Socket(fd), server = server, host = host, policy = reading_now(s), data = s.host,
			// How much moved and when it is over comes from the kernel already, for the app's own end.
			tells = proc(data: rawptr, event: Event) {
				#partial switch e in event {
				case Flow_Moved, Flow_Closed, Flow_Placed, ^Flow: event_free(event)
				case: host_tell(cast(^Filter_Host)data, event)
				}
			},
			marks = proc(data: rawptr, socket: net.TCP_Socket) {
				SO_MARK :: 36
				mark := u32(OWN_MARK)
				posix.setsockopt(posix.FD(socket), posix.SOL_SOCKET, posix.Sock_Option(SO_MARK), &mark, size_of(mark))
			},
		})
	}
}

@(private = "file")
address_of_socket :: proc(a: ^posix.sockaddr_storage) -> (Address, u16) {
	if a.ss_family == .INET6 {
		six := cast(^posix.sockaddr_in6)a
		return address_v6(transmute([16]u8)six.sin6_addr), u16(six.sin6_port)
	}
	four := cast(^posix.sockaddr_in)a
	b := transmute([4]u8)four.sin_addr
	return address_v4(b[0], b[1], b[2], b[3]), u16(four.sin_port)
}

// The policy as it is, in memory that stays until the relay is gone.
@(private = "file")
reading_now :: proc(s: ^Linux_Filter) -> ^Reading_Policy {
	if s.reading_of != s.host.relay { readings_free(s); s.reading_of = s.host.relay }
	if len(s.readings) == 0 do append(&s.readings, new_clone(wire_copy(s.host.reading)))
	return s.readings[len(s.readings) - 1]
}

@(private = "file")
readings_free :: proc(s: ^Linux_Filter) {
	for r in s.readings { wire_free(r); free(r) }
	clear(&s.readings)
}

@(private = "file")
catcher_open :: proc(is_v6: bool) -> (fd: posix.FD, port: u16) {
	fd = posix.socket(is_v6 ? .INET6 : .INET, .STREAM)
	if fd == -1 do return -1, 0
	posix.fcntl(fd, .SETFD, i32(posix.FD_CLOEXEC))
	posix.fcntl(fd, .SETFL, transmute(i32)posix.O_Flags{.NONBLOCK})
	size: posix.socklen_t
	a: posix.sockaddr_storage
	if is_v6 {
		one: [16]u8
		one[15] = 1
		(cast(^posix.sockaddr_in6)&a)^ = {sin6_family = .INET6, sin6_addr = transmute(posix.in6_addr)one}
		size = size_of(posix.sockaddr_in6)
	} else {
		(cast(^posix.sockaddr_in)&a)^ = {sin_family = .INET, sin_addr = transmute(posix.in_addr)[4]u8{127, 0, 0, 1}}
		size = size_of(posix.sockaddr_in)
	}
	if posix.bind(fd, cast(^posix.sockaddr)&a, size) != .OK || posix.listen(fd, 512) != .OK || posix.getsockname(fd, cast(^posix.sockaddr)&a, &size) != .OK { posix.close(fd); return -1, 0 }
	_, port = address_of_socket(&a)
	return
}

// ── Rules and what is open ──

@(private = "file")
linux_changes :: proc(h: ^Filter_Host) -> (problem: string) {
	s := cast(^Linux_Filter)h.state
	s.look_at = 0
	// The next connection gets the policy as it is now. Those that are read already keep theirs.
	if h.relay != nil && len(s.readings) > 0 && !wire_same(s.readings[len(s.readings) - 1]^, h.reading) do append(&s.readings, new_clone(wire_copy(h.reading)))
	if h.relay == nil { readings_free(s); s.reading_of = nil }
	if s.only_looks do return ""
	// What was blocked may be allowed now, so the kernel forgets that it was.
	if len(s.refused.entries) > 0 {
		recent_keep(&s.refused, 0)
		b := make([dynamic]u8, context.temp_allocator)
		DELETE, MARK, MASK :: 2, 8, 21
		for family in ([2]u8{2, 10}) {
			clear(&b)
			start := nl_begin_netfilter(&b, NF_CONNTRACK, DELETE, NL_ACK, family = family)
			nl_put_u32(&b, MARK, MARK_BLOCKED)
			nl_put_u32(&b, MASK, MARK_STATE)
			nl_end(&b, start)
			netlink_request(s.tracks, b[:], s.buffer)
		}
	}
	setup := Firewall_Setup{kind = filter_acts(h.filter.rules) ? .Holds : .Copies, reads = h.filter.rules.can_read}
	if setup.reads {
		for &fd, i in s.catchers do if fd == -1 do fd, s.ports[i] = catcher_open(i == 1)
		setup.port_v4, setup.port_v6 = s.ports[0], s.ports[1]
	} else {
		for &fd, i in s.catchers do if fd != -1 { posix.close(fd); fd, s.ports[i] = -1, 0 }
	}
	if setup == s.setup do return ""
	problem = firewall_load(setup)
	if problem == "" do s.setup = setup
	drain(s, s.changes)
	return
}

@(private = "file")
wire_same :: proc(a, b: $T) -> bool {
	first, second := make([dynamic]u8, context.temp_allocator), make([dynamic]u8, context.temp_allocator)
	wire_put(&first, a)
	wire_put(&second, b)
	return string(first[:]) == string(second[:])
}

// Ends it for both sides: the kernel closes the socket and tells the other end, and what still comes is refused.
@(private = "file")
cut :: proc(s: ^Linux_Filter, key: Linux_Key, is_inbound, tries_both: bool) {
	b := make([dynamic]u8, context.temp_allocator)
	NEW, MARK, MASK :: 0, 8, 21
	for turned in ([2]bool{is_inbound, !is_inbound}) {
		clear(&b)
		start := nl_begin_netfilter(&b, NF_CONNTRACK, NEW, NL_ACK, family = key.local.is_v6 ? 10 : 2)
		protocol := u8(key.transport == .TCP ? IP_TCP : IP_UDP)
		if turned do track_put(&b, key.remote, key.local, key.remote_port, key.local_port, protocol)
		else do track_put(&b, key.local, key.remote, key.local_port, key.remote_port, protocol)
		nl_put_u32(&b, MARK, MARK_BLOCKED)
		nl_put_u32(&b, MASK, MARK_STATE)
		nl_end(&b, start)
		if netlink_request(s.tracks, b[:], s.buffer) == 0 || !tries_both do break
	}
	if key.transport == .UDP { refuse(s, key); return }
	request := diag_request(DIAG_DESTROY, NL_ACK, .TCP, key.local, key.remote, key.local_port, key.remote_port)
	netlink_request(s.owners.diag, request[:], s.buffer)
}

// Somebody else took the table away, like `nft flush ruleset` does when another firewall starts. It comes back, a second
// later, so that two programs that both do this don't keep each other busy.
@(private = "file")
read_changes :: proc(s: ^Linux_Filter) {
	is_gone := false
	TABLE_NEW, TABLE_GONE, NAME :: 0, 2, 1
	for {
		rest := netlink_receive(s.changes, s.buffer, false)
		if rest == nil do break
		for m in nl_next(&rest) do if m.kind >> 8 == NF_TABLES && len(m.body) > 4 {
			if kind := m.kind & 0xff; kind == TABLE_NEW || kind == TABLE_GONE {
				attributes := m.body[4:]
				for a in nl_attribute(&attributes) do if a.kind == NAME && strings.trim_right_null(string(a.value)) == "ice_odin" do is_gone = kind == TABLE_GONE
			}
		}
	}
	if is_gone && !s.only_looks do s.reload_at = host_clock() + 1
}

@(private = "file")
forget :: proc(s: ^Linux_Filter, id: u64) {
	f, ok := &s.flows[id]
	if !ok do return
	let_go(s, f)
	delete(f.held)
	if s.by_key[f.key] == id do delete_key(&s.by_key, f.key)
	delete_key(&s.flows, id)
}

@(private = "file")
close_flow :: proc(s: ^Linux_Filter, id: u64, out: u64 = 0, inn: u64 = 0) {
	filter_closed(s.host.filter, id, out, inn, now_moment())
	forget(s, id)
}

// ── How much moved, and what is over ──

@(private = "file")
read_ends_tcp :: proc(s: ^Linux_Filter) {
	look: Look
	defer look_free(&look)
	for {
		bytes := netlink_receive(s.ends_tcp, s.buffer, false)
		if bytes == nil do break
		parse_diag(bytes, .TCP, &look)
	}
	for seen in look.seen do if id, ok := s.by_key[Linux_Key{seen.local, seen.remote, seen.local_port, seen.remote_port, .TCP}]; ok do close_flow(s, id, seen.out, seen.inn)
}

@(private = "file")
flow_of_track :: proc(s: ^Linux_Filter, t: Track) -> (id: u64, ok: bool) {
	if t.protocol != IP_UDP do return
	if id, ok = s.by_key[Linux_Key{t.from, t.to, t.from_port, t.to_port, .UDP}]; ok do return
	return s.by_key[Linux_Key{t.to, t.from, t.to_port, t.from_port, .UDP}]
}

// What was said, without the headers the kernel counts along.
@(private = "file")
amounts_of_track :: proc(t: Track, is_inbound: bool) -> (out, inn: u64) {
	header := u64(t.from.is_v6 ? 40 : 20) + UDP_HEADER
	out, inn = t.out - min(t.out, t.out_packets * header), t.inn - min(t.inn, t.in_packets * header)
	if is_inbound do out, inn = inn, out
	return
}

@(private = "file")
read_ends_udp :: proc(s: ^Linux_Filter) {
	for {
		rest := netlink_receive(s.ends_udp, s.buffer, false)
		if rest == nil do break
		for m in nl_next(&rest) {
			t := track_parse(m.body) or_continue
			id := flow_of_track(s, t) or_continue
			close_flow(s, id, amounts_of_track(t, s.flows[id].is_inbound))
		}
	}
}

// All of them at once. `is_first`: what is open now was open before Ice began.
@(private = "file")
look_around :: proc(s: ^Linux_Filter, is_first: bool) {
	s.look += 1
	now := now_moment()
	look: Look
	defer look_free(&look)
	finds_new := is_first || s.only_looks || s.has_missed
	s.has_missed = false
	is_fine := finds_new ? sockets_look(&look) : sockets_list(&look)
	own := i32(posix.getpid())
	for seen in look.seen {
		key := Linux_Key{seen.local, seen.remote, seen.local_port, seen.remote_port, seen.transport}
		if id, is_known := s.by_key[key]; is_known {
			(&s.flows[id]).look = s.look
			if seen.is_counted do filter_moved(s.host.filter, id, seen.out, seen.inn, now)
			continue
		}
		if !finds_new || seen.pid == own || address_is_loopback(seen.remote) || address_is_multicast(seen.remote) || address_is_none(seen.remote) || seen.local == seen.remote do continue
		is_inbound := seen.transport == .TCP && look.listening[{seen.local_port, .TCP}]
		id := flow_id_new()
		was_open := !s.only_looks || is_first
		verdict, _ := filter_open(s.host.filter, {
			id = id, program = owners_program(&s.owners, seen.pid, seen.uid), local = seen.local, remote = seen.remote, local_port = seen.local_port,
			remote_port = seen.remote_port, transport = seen.transport, is_inbound = is_inbound, was_open = was_open,
		}, host_clock(), now)
		if verdict == .Drop { cut(s, key, is_inbound, true); continue }
		s.flows[id] = {key = key, is_inbound = is_inbound, was_open = was_open, look = s.look}
		s.by_key[key] = id
		// What moved before isn't something Ice saw.
		if was_open do filter_skip(s.host.filter, id, seen.out, seen.inn)
		else if seen.is_counted do filter_moved(s.host.filter, id, seen.out, seen.inn, now)
	}
	if !is_first && !s.only_looks do look_at_udp(s, now)
	gone := make([dynamic]u64, context.temp_allocator)
	for id, f in s.flows {
		if !filter_is_open(s.host.filter, id) do append(&gone, id)
		// Closed ones are told by the kernel. This is for a message that was lost, and it takes two looks to be sure.
		else if is_fine && !f.is_paused && f.look < s.look - 1 && (f.key.transport == .TCP || f.was_open || s.only_looks) do append(&gone, id)
	}
	for id in gone do close_flow(s, id)
}

@(private = "file")
look_at_udp :: proc(s: ^Linux_Filter, now: Moment) {
	has_udp := false
	for _, f in s.flows do if f.key.transport == .UDP && !f.was_open { has_udp = true; break }
	if !has_udp do return
	GET, MARK, MASK :: 1, 8, 21
	b := make([dynamic]u8, context.temp_allocator)
	start := nl_begin_netfilter(&b, NF_CONNTRACK, GET, NL_DUMP)
	nl_put_u32(&b, MARK, MARK_UDP)
	nl_put_u32(&b, MASK, MARK_UDP)
	nl_end(&b, start)
	drain(s, s.tracks)
	if posix.send(s.tracks, raw_data(b[:]), len(b), {}) < 0 do return
	for {
		rest := netlink_receive(s.tracks, s.buffer, true)
		if rest == nil do return
		for m in nl_next(&rest) {
			if m.kind == NL_DONE || m.kind == NL_ERROR do return
			t := track_parse(m.body) or_continue
			id := flow_of_track(s, t) or_continue
			f := &s.flows[id]
			f.look = s.look
			out, inn := amounts_of_track(t, f.is_inbound)
			filter_moved(s.host.filter, id, out, inn, now)
		}
	}
}

// ── Interfaces ──

@(private = "file")
device_of :: proc(s: ^Linux_Filter, index: u32) -> Linux_Device {
	if index == 0 do return {}
	if known, ok := s.devices[index]; ok do return known
	// A number isn't used twice while the computer runs, except when somebody asks for it. So few are ever dropped.
	if len(s.devices) >= 256 { for _, d in s.devices do delete(d.name); clear(&s.devices) }
	room: [posix.IF_NAMESIZE]u8
	name := string(posix.if_indextoname(index, raw_data(room[:])))
	WITHOUT_HARDWARE, PPP :: "65534", "512" // tunnels of WireGuard, OpenVPN and others, and dialled ones
	kind, _ := os.read_entire_file(fmt.tprintf("/sys/class/net/%s/type", name), context.temp_allocator)
	text := strings.trim_space(string(kind))
	d := Linux_Device{strings.clone(name), text == WITHOUT_HARDWARE || text == PPP}
	s.devices[index] = d
	return d
}
