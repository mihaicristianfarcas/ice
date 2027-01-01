package ice

import "core:c"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"

// Which name an address was reached by. Two things pass by in the open: lookups (DNS), and the greeting that begins an
// encrypted connection (TLS, also inside QUIC), which has the name in it. Ice only listens. It never looks up anything itself, because that
// would tell somebody else what is being looked at.
//
// Listening takes the system's capture library (libpcap, or Npcap on Windows) and its permission. Without them everything
// else still works, and addresses keep the name of the network they belong to.

ANSWERS_KEPT :: 4_096
QUESTIONS_KEPT :: 512
DEVICES_MAX :: 8
READERS_KEPT :: 64 // QUIC greetings that are still coming in, in pieces

// The first bytes of lookups and of greetings. The kernel leaves everything else out, so a large download costs nothing.
// What a QUIC connection begins with is told by its first three bits.
CAPTURE_FILTER :: "udp port 53 or (ip and tcp dst port 443 and tcp[(tcp[12] & 0xf0) >> 2] = 22) or (ip6 and tcp dst port 443 and ip6[40 + ((ip6[52] & 0xf0) >> 2)] = 22) or (ip and udp dst port 443 and udp[8] & 0xe0 = 0xc0) or (ip6 and udp dst port 443 and ip6[48] & 0xe0 = 0xc0)"
CAPTURE_LENGTH :: 2_048
CAPTURE_WAIT :: 1_000 // milliseconds in which packets gather, so that a busy network doesn't wake Ice for each one

@(private = "file")
Answer :: struct {
	host:    string, // owned, and so are these
	aliases: []string, // the names between that one and the address
	lookup:  Lookup,
}

@(private = "file")
Question_Key :: struct { server: Address, port, id: u16 }

@(private = "file")
Greeting_Key :: struct { local, remote: Address, local_port, remote_port: u16, transport: Transport }

@(private = "file")
Greeting :: struct {
	hello: ^Hello, // owned, nil once the connection has it. Its name is "" when it didn't fit into the first packet
	host:  string, // owned
	at:    Moment,
}

@(private = "file")
Device :: struct {
	names:  ^Names,
	name:   string, // owned
	handle: rawptr,
	link:   c.int,
	thread: ^thread.Thread,
	is_gone: bool, // atomic
}

Names :: struct {
	mutex:     sync.Mutex, // for the four maps
	answers:   map[Address]Answer,
	questions: map[Question_Key]Moment,
	greetings: map[Greeting_Key]Greeting,
	readers:   map[Greeting_Key]^Quic_Reader,
	devices:   [dynamic]^Device,
	is_over:   bool, // atomic
	pcap:      ^Pcap,
}

// nil when Ice may not listen, or can't.
names_open :: proc() -> ^Names {
	pcap := pcap_library()
	if pcap == nil do return nil
	n := new(Names)
	n.pcap = pcap
	names_refresh(n)
	if len(n.devices) == 0 {
		names_close(n)
		return nil
	}
	return n
}

// Listens on whatever is there and isn't listened on yet.
names_refresh :: proc(n: ^Names) {
	#reverse for d, i in n.devices do if sync.atomic_load(&d.is_gone) {
		device_free(d)
		ordered_remove(&n.devices, i)
	}
	when ODIN_OS == .Linux {
		// Linux has one device for all of them.
		if len(n.devices) == 0 do device_open(n, "any")
	} else {
		message: [256]u8
		list: ^Pcap_Device
		if n.pcap.findalldevs(&list, raw_data(message[:])) != 0 do return
		defer n.pcap.freealldevs(list)
		next: for d := list; d != nil; d = d.next {
			// Not itself, and only with an address: a Mac has a dozen that lead nowhere.
			if d.flags & PCAP_LOOPBACK != 0 || d.addresses == nil || len(n.devices) >= DEVICES_MAX do continue
			for open in n.devices do if open.name == string(d.name) do continue next
			device_open(n, d.name)
		}
	}
}

@(private = "file")
device_open :: proc(n: ^Names, name: cstring) {
	message: [256]u8
	handle := n.pcap.open_live(name, CAPTURE_LENGTH, 0, CAPTURE_WAIT, raw_data(message[:]))
	if handle == nil do return
	is_set := pcap_filter(n.pcap, handle, CAPTURE_FILTER) == ""
	when ODIN_OS == .Linux do is_set = is_set && n.pcap.setnonblock(handle, 1, raw_data(message[:])) == 0
	if !is_set {
		n.pcap.close(handle)
		return
	}
	d := new(Device)
	d.names, d.name, d.handle, d.link = n, strings.clone(string(name)), handle, n.pcap.datalink(handle)
	d.thread = thread.create_and_start_with_poly_data(d, device_run)
	append(&n.devices, d)
}

@(private = "file")
device_run :: proc(d: ^Device) {
	n := d.names
	for !sync.atomic_load(&n.is_over) {
		when ODIN_OS == .Linux {
			// On Linux the library itself can wait for ever on a quiet network, and then Ice couldn’t quit. So the waiting
			// is done here, with an end to it.
			if !pcap_waits(n.pcap, d.handle, CAPTURE_WAIT) do continue
		}
		header: ^Pcap_Header
		data: [^]u8
		got := n.pcap.next_ex(d.handle, &header, &data)
		if got < 0 do break // the network it listened on is gone
		if got > 0 do names_packet(n, data[:header.captured], d.link, now_moment())
		free_all(context.temp_allocator)
	}
	sync.atomic_store(&d.is_gone, true)
}

@(private = "file")
device_free :: proc(d: ^Device) {
	thread.join(d.thread)
	thread.destroy(d.thread)
	d.names.pcap.close(d.handle)
	delete(d.name)
	free(d)
}

names_close :: proc(n: ^Names) {
	if n == nil do return
	sync.atomic_store(&n.is_over, true)
	for d in n.devices do device_free(d)
	delete(n.devices)
	names_clear(n)
	free(n)
}

names_clear :: proc(n: ^Names) {
	for _, a in n.answers do answer_free(a)
	for _, g in n.greetings do greeting_free(g)
	readers_clear(n)
	delete(n.answers)
	delete(n.questions)
	delete(n.greetings)
	delete(n.readers)
}

@(private = "file")
answer_free :: proc(a: Answer) {
	delete(a.host)
	texts_free(a.aliases)
}

@(private = "file")
greeting_free :: proc(g: Greeting) { delete(g.host); hello_free(g.hello) }

@(private = "file")
readers_clear :: proc(n: ^Names) {
	for _, r in n.readers { quic_reader_free(r); free(r) }
	clear(&n.readers)
}

// ── What passes by ──

names_packet :: proc(n: ^Names, bytes: []u8, link: i32, now: Moment) {
	p, ok := parse_packet(bytes, link)
	if !ok do return
	if p.transport == .UDP && p.to_port == 443 {
		greeting_quic(n, p, now)
		return
	}
	if p.transport == .UDP {
		q: ^Name_Question
		{
			context.allocator = context.temp_allocator
			q = dns_parse(p.body)
		}
		if q == nil do return
		host := host_name(transmute([]u8)q.name, context.temp_allocator)
		// Addresses only: A, AAAA, and HTTPS, which browsers ask at the same time.
		if host == "" || q.kind != "A" && q.kind != "AAAA" && q.kind != "HTTPS" do return
		sync.guard(&n.mutex)
		if !q.is_response {
			if p.to_port != 53 do return
			if len(n.questions) >= QUESTIONS_KEPT do clear(&n.questions)
			n.questions[{p.to, p.from_port, q.id}] = now
			return
		}
		if p.from_port != 53 do return
		_, asked_at := delete_key(&n.questions, Question_Key{p.from, p.to_port, q.id})
		if asked_at == 0 do asked_at = now
		// Most systems first answer with other names (CNAME), and the addresses come at the end.
		aliases := make([dynamic]string, context.temp_allocator)
		addresses := make([dynamic]Address, context.temp_allocator)
		for a in q.answers do if a.kind == "A" || a.kind == "AAAA" do if address, is_one := address_parse(a.value); is_one do append(&addresses, address)
		for a in q.answers {
			alias := host_name(transmute([]u8)dns_alias(a), context.temp_allocator)
			if alias != "" && alias != host && len(aliases) < LOOKUP_ALIASES_MAX && !slice.contains(aliases[:], alias) do append(&aliases, alias)
		}
		for a in addresses {
			old, is_known := n.answers[a]
			if is_known do answer_free(old)
			else if len(n.answers) >= ANSWERS_KEPT do answers_thin(n)
			n.answers[a] = {strings.clone(host), texts_clone(aliases[:]), {asked_at, now, p.from, len(addresses)}}
		}
		return
	}
	if !tls_looks_like_hello(p.body) do return
	if hello, _ := tls_hello_parse(p.body, true); hello != nil {
		sync.guard(&n.mutex)
		greeting_keep(n, {p.from, p.to, p.from_port, p.to_port, .TCP}, hello, now)
	}
}

// Takes the greeting over. The lock is held.
@(private = "file")
greeting_keep :: proc(n: ^Names, key: Greeting_Key, hello: ^Hello, now: Moment) {
	if old, is_known := n.greetings[key]; is_known do greeting_free(old)
	else if len(n.greetings) >= ANSWERS_KEPT do greetings_thin(n)
	n.greetings[key] = {hello, strings.clone(hello.name), now}
}

@(private = "file")
greeting_quic :: proc(n: ^Names, p: Packet, now: Moment) {
	sync.guard(&n.mutex)
	key := Greeting_Key{p.from, p.to, p.from_port, p.to_port, .UDP}
	// Another one follows when the first came to nothing. Once it is known, the rest of the beginning says nothing new.
	if g, is_known := n.greetings[key]; is_known && now - g.at < 10 do return
	reader, is_begun := n.readers[key]
	if !is_begun {
		// Whoever sends the beginnings of thousands of connections only gets the others forgotten.
		if len(n.readers) >= READERS_KEPT do readers_clear(n)
		reader = new(Quic_Reader)
		n.readers[key] = reader
	}
	hello, wants_more := quic_reader_feed(reader, p.body)
	if hello != nil do greeting_keep(n, key, hello, now)
	if wants_more do return
	delete_key(&n.readers, key)
	quic_reader_free(reader)
	free(reader)
}

texts_free :: proc(texts: []string) {
	for t in texts do delete(t)
	delete(texts)
}

texts_clone :: proc(texts: []string, allocator := context.allocator) -> []string {
	if len(texts) == 0 do return nil
	out := make([]string, len(texts), allocator)
	for t, i in texts do out[i] = strings.clone(t, allocator)
	return out
}

// The oldest quarter goes. The moments before which something is old.
old_before :: proc(moments: []Moment) -> Moment {
	slice.sort(moments)
	return moments[len(moments) / 4]
}

@(private = "file")
answers_thin :: proc(n: ^Names) {
	moments := make([dynamic]Moment, 0, len(n.answers), context.temp_allocator)
	for _, a in n.answers do append(&moments, a.lookup.answered_at)
	limit := old_before(moments[:])
	old := make([dynamic]Address, context.temp_allocator)
	for key, a in n.answers do if a.lookup.answered_at <= limit do append(&old, key)
	for key in old {
		_, a := delete_key(&n.answers, key)
		answer_free(a)
	}
}

@(private = "file")
greetings_thin :: proc(n: ^Names) {
	moments := make([dynamic]Moment, 0, len(n.greetings), context.temp_allocator)
	for _, g in n.greetings do append(&moments, g.at)
	limit := old_before(moments[:])
	old := make([dynamic]Greeting_Key, context.temp_allocator)
	for key, g in n.greetings do if g.at <= limit do append(&old, key)
	for key in old {
		_, g := delete_key(&n.greetings, key)
		greeting_free(g)
	}
}

Heard :: struct {
	host:       string, // it and the aliases live until the end of the look
	aliases:    []string,
	lookup:     Lookup,
	greeted_at: Moment,
	hello:      ^Hello, // the caller owns it, and gets it once
}

// What a connection said itself counts more than what was looked up for its address, because one address serves many names.
names_of :: proc(n: ^Names, s: Seen) -> (h: Heard) {
	sync.guard(&n.mutex)
	if g, ok := &n.greetings[{s.local, s.remote, s.local_port, s.remote_port, s.transport}]; ok {
		h.host, h.greeted_at, h.hello = strings.clone(g.host, context.temp_allocator), g.at, g.hello
		g.hello = nil
	}
	if a, ok := n.answers[s.remote]; ok && (h.host == "" || h.host == a.host) {
		if h.host == "" do h.host = strings.clone(a.host, context.temp_allocator)
		h.lookup, h.aliases = a.lookup, texts_clone(a.aliases, context.temp_allocator)
	}
	return
}
