package ice

import "base:runtime"
import "core:encoding/endian"
import "core:math/rand"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"

// Named by what they promise. The noise is seeded, so a failure can be had again.

noise :: proc(state: ^rand.Default_Random_State, seed: u64) -> runtime.Random_Generator {
	state^ = rand.create(seed)
	return rand.default_random_generator(state)
}

// Half of the time something real with a few bytes changed, because plain noise never gets past the first check.
damaged :: proc(good: []u8) -> []u8 {
	b: []u8
	if rand.float64() < 0.5 && len(good) > 0 {
		b = slice.clone(good, context.temp_allocator)
		for _ in 0 ..< 1 + rand.int_max(6) do b[rand.int_max(len(b))] = u8(rand.uint32())
		b = b[:rand.int_max(len(b) + 1)]
	} else {
		b = make([]u8, rand.int_max(200), context.temp_allocator)
		for &v in b do v = u8(rand.uint32())
	}
	// In memory of its own size, so that a read past the end is seen by the address sanitizer.
	return slice.clone(b, context.temp_allocator)
}

NOISE_ROUNDS :: 20_000

// ── Addresses ──

@(test)
one_address_is_one_place_however_it_is_written :: proc(t: ^testing.T) {
	a, _ := address_parse("::ffff:10.0.0.1")
	b, _ := address_parse("10.0.0.1")
	testing.expect_value(t, a, b)
	c, _ := address_parse("2001:DB8:0:0:0:0:0:1")
	testing.expect_value(t, address_text(c), "2001:db8::1")
	for wrong in ([]string{"", "1.2.3", "1.2.3.4.5", "256.1.1.1", ":::", "1::2::3", "12345::", "g::"}) {
		_, ok := address_parse(wrong)
		testing.expectf(t, !ok, "%q isn’t an address", wrong)
	}
}

@(test)
every_address_reads_back_as_itself :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 1)
	for _ in 0 ..< 5_000 {
		bytes: [16]u8
		for &b in bytes do b = rand.float64() < 0.5 ? 0 : u8(rand.uint32())
		a := rand.float64() < 0.5 ? address_v6(bytes) : address_v4(bytes[0], bytes[1], bytes[2], bytes[3])
		back, ok := address_parse(address_text(a))
		if !testing.expectf(t, ok && back == a, "%s", address_text(a)) do return
		free_all(context.temp_allocator)
	}
}

@(test)
well_known_addresses_have_their_owner :: proc(t: ^testing.T) {
	testing.expect_value(t, owner_of(address_v4(1, 1, 1, 1)).organization, "Cloudflare")
	testing.expect_value(t, owner_of(address_v4(192, 168, 1, 1)).organization, "your local network")
	testing.expect_value(t, networks_open(NETWORKS[:len(NETWORKS) - 1]).bytes == nil, true)
}

// ── What the systems say ──

@(private = "file")
NETTOP := `,bytes_in,bytes_out,
Some, Helper (R.512,900,120,
tcp4 192.168.1.4:64534<->203.0.113.10:443,900,120,
tcp6 2001:db8::4.64535<->2001:db8::10.443,7,8,
tcp6 fe80::1%en0.49152<->fe80::2%en0.49237,1,2,
tcp4 *:7000<->*:*,,,
udp4 *:5353<->*:*,12,13,
tcp4 192.168.1.4:7000<->192.168.1.9:50000,,,
quiet.9,0,0,
udp4 192.168.1.4:50734<->203.0.113.11:443,5,6,
`

@(test)
nettop_rows_belong_to_the_program_above_them :: proc(t: ^testing.T) {
	look: Look
	defer look_free(&look)
	parse_nettop(NETTOP, &look)
	if !testing.expect_value(t, len(look.seen), 5) do return
	first := look.seen[0]
	testing.expect_value(t, first.pid, 512)
	testing.expect_value(t, address_text(first.remote), "203.0.113.10")
	testing.expect(t, first.inn == 900 && first.out == 120 && first.remote_port == 443)
	testing.expect_value(t, address_text(look.seen[1].remote), "2001:db8::10")
	testing.expect_value(t, look.seen[2].remote_port, 49_237)
	testing.expect(t, look.listening[{7000, .TCP}])
	testing.expect(t, look.seen[4].pid == 9 && look.seen[4].transport == .UDP)
}

@(private = "file")
diag_message :: proc(state: u8, out, inn: u64) -> []u8 {
	b := make([]u8, 16 + DIAG_ROW + 4 + 136, context.temp_allocator)
	endian.unchecked_put_u32le(b[0:], u32(len(b)))
	endian.unchecked_put_u16le(b[4:], 20)
	row := b[16:]
	row[0], row[1] = 2, state
	endian.unchecked_put_u16be(row[4:], 40_000)
	endian.unchecked_put_u16be(row[6:], 443)
	copy(row[8:], []u8{192, 168, 1, 4})
	copy(row[24:], []u8{203, 0, 113, 10})
	endian.unchecked_put_u32le(row[64:], 1000)
	endian.unchecked_put_u32le(row[68:], 77)
	endian.unchecked_put_u16le(row[DIAG_ROW:], 4 + 136)
	endian.unchecked_put_u16le(row[DIAG_ROW + 2:], 2)
	endian.unchecked_put_u64le(row[DIAG_ROW + 4 + 120:], out)
	endian.unchecked_put_u64le(row[DIAG_ROW + 4 + 128:], inn)
	return b
}

@(test)
the_kernels_list_says_who_and_how_much :: proc(t: ^testing.T) {
	look: Look
	defer look_free(&look)
	done, refused := parse_diag(diag_message(1, 1234, 5678), .TCP, &look)
	testing.expect(t, !done && !refused)
	parse_diag(diag_message(TCP_LISTEN, 0, 0), .TCP, &look)
	if !testing.expect_value(t, len(look.seen), 1) do return
	s := look.seen[0]
	testing.expect(t, s.is_counted && s.out == 1234 && s.inn == 5678 && s.inode == 77 && s.uid == 1000 && s.remote_port == 443)
	testing.expect_value(t, address_text(s.remote), "203.0.113.10")
	testing.expect(t, look.listening[{40_000, .TCP}])
	end := [16]u8{0 = 16, 4 = 3}
	done, _ = parse_diag(end[:], .TCP, &look)
	testing.expect(t, done)
}

// A lookup of www.example.com that is first answered with another name, then with two addresses.
@(private = "file")
DNS_ANSWER := []u8{
	0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0,
	3, 'W', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
	0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 1, 'e', 0xc0, 16,
	0xc0, 45, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 10,
	0xc0, 45, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 11,
}

@(test)
a_lookup_leads_to_every_address_in_its_answer :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	q := dns_parse(DNS_ANSWER)
	if !testing.expect(t, q != nil) do return
	testing.expect(t, q.is_response && q.id == 0x1234 && q.kind == "A")
	testing.expect_value(t, q.name, "Www.example.com")
	addresses: [dynamic]Address
	for a in q.answers do dns_addresses(a, &addresses)
	if !testing.expect_value(t, len(addresses), 2) do return
	testing.expect_value(t, address_text(addresses[1]), "203.0.113.11")
	circle := []u8{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}
	testing.expect(t, dns_parse(circle) == nil, "a name that points at itself has to end")
}

@(private = "file")
greeting_make :: proc(host: string) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3)
	for _ in 0 ..< 32 do append(&b, 9)
	append(&b, 0, 0, 2, 0x13, 1, 1, 0, 0, 0)
	append(&b, 0, 43, 0, 3, 2, 3, 4) // another extension first
	n := len(host)
	append(&b, 0, 0, 0, u8(n + 5), 0, u8(n + 3), 0, 0, u8(n))
	append(&b, ..transmute([]u8)host)
	b[4], b[8], b[51] = u8(len(b) - 5), u8(len(b) - 9), u8(len(b) - 52)
	return b[:]
}

@(test)
a_greeting_says_which_name_was_asked_for :: proc(t: ^testing.T) {
	whole := greeting_make("Shop.Example.com")
	host, ok := parse_greeting(whole)
	testing.expect(t, ok)
	testing.expect_value(t, host, "shop.example.com")
	// Cut off before the name: still a greeting, without one.
	host, ok = parse_greeting(whole[:60])
	testing.expect(t, ok && host == "")
	host, ok = parse_greeting(transmute([]u8)string("GET / HTTP/1.1\r\n"))
	testing.expect(t, !ok)
	host, _ = parse_greeting(greeting_make("evil\x1b[2J.example"))
	testing.expect_value(t, host, "")
}

@(private = "file")
packet_make :: proc(from, to: [4]u8, from_port, to_port: u16, is_udp: bool, body: []u8) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	for _ in 0 ..< 12 do append(&b, 2)
	append(&b, 8, 0)
	head := is_udp ? 8 : 20
	total := 20 + head + len(body)
	append(&b, 0x45, 0, u8(total >> 8), u8(total), 0, 0, 0, 0, 64, is_udp ? 17 : 6, 0, 0)
	from, to := from, to
	append(&b, ..from[:])
	append(&b, ..to[:])
	append(&b, u8(from_port >> 8), u8(from_port), u8(to_port >> 8), u8(to_port))
	if is_udp do append(&b, 0, u8(8 + len(body)), 0, 0)
	else do append(&b, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0)
	append(&b, ..body)
	return b[:]
}

@(test)
names_that_passed_by_belong_to_their_connection :: proc(t: ^testing.T) {
	n: Names
	defer names_clear(&n)
	question := slice.clone(DNS_ANSWER[:33], context.temp_allocator)
	question[2], question[3], question[7] = 1, 0, 0
	names_packet(&n, packet_make({192, 168, 1, 4}, {192, 0, 2, 53}, 5000, 53, true, question), LINK_ETHERNET, 100)
	names_packet(&n, packet_make({192, 0, 2, 53}, {192, 168, 1, 4}, 53, 5000, true, DNS_ANSWER), LINK_ETHERNET, 100.02)
	s := Seen{local = address_v4(192, 168, 1, 4), remote = address_v4(203, 0, 113, 10), local_port = 40_000, remote_port = 443}
	heard := names_of(&n, s)
	testing.expect_value(t, heard.host, "www.example.com")
	testing.expect(t, heard.lookup.asked_at == 100 && heard.lookup.answered_at == 100.02 && heard.lookup.addresses == 2 && heard.greeted_at == 0)
	testing.expect(t, len(heard.aliases) == 1 && heard.aliases[0] == "e.example.com")
	// What the connection says itself counts more, and then the lookup was for something else.
	names_packet(&n, packet_make({192, 168, 1, 4}, {203, 0, 113, 10}, 40_000, 443, false, greeting_make("other.example")), LINK_ETHERNET, 100.1)
	heard = names_of(&n, s)
	testing.expect_value(t, heard.host, "other.example")
	testing.expect(t, heard.lookup.asked_at == 0 && len(heard.aliases) == 0 && heard.greeted_at == 100.1 && heard.hello != nil)
	hello_free(heard.hello)
	// The greeting itself is given out once.
	testing.expect(t, names_of(&n, s).hello == nil)
}

@(test)
a_quic_connection_says_its_name_too :: proc(t: ^testing.T) {
	n: Names
	defer names_clear(&n)
	message := hello_message("quic.example")
	half := len(message) / 2
	// Browsers cut the greeting into pieces, and the second can come first.
	for piece, i in ([][]u8{quic_initial_make({1, 2, 3, 4}, message[half:], half, 1), quic_initial_make({1, 2, 3, 4}, message[:half])}) {
		defer delete(piece)
		names_packet(&n, packet_make({192, 168, 1, 4}, {203, 0, 113, 10}, 40_000, 443, true, piece), LINK_ETHERNET, 100 + f64(i))
	}
	s := Seen{local = address_v4(192, 168, 1, 4), remote = address_v4(203, 0, 113, 10), local_port = 40_000, remote_port = 443, transport = .UDP}
	heard := names_of(&n, s)
	defer hello_free(heard.hello)
	testing.expect(t, heard.host == "quic.example" && heard.greeted_at == 101 && heard.hello != nil && len(n.readers) == 0)
	// A TCP connection between the same two ports is another one.
	s.transport = .TCP
	testing.expect_value(t, names_of(&n, s).host, "")
	// Beginnings that never go on don’t pile up.
	for port in u16(1) ..= 500 {
		piece := quic_initial_make({1, 2, 3, 4}, message[:half])
		defer delete(piece)
		names_packet(&n, packet_make({192, 168, 1, 4}, {203, 0, 113, 10}, port, 443, true, piece), LINK_ETHERNET, 200)
	}
	testing.expect(t, len(n.readers) > 0 && len(n.readers) <= READERS_KEPT)
}

@(test)
noise_never_breaks_a_parser :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 2)
	names: Names
	defer names_clear(&names)
	look: Look
	defer look_free(&look)
	good := [][]u8{DNS_ANSWER, slice.clone(greeting_make("shop.example.com")), slice.clone(diag_message(1, 5, 6)), slice.clone(packet_make({10, 0, 0, 1}, {203, 0, 113, 1}, 53, 53, true, DNS_ANSWER)), transmute([]u8)NETTOP}
	defer for g in good[1:4] do delete(g)
	links := [?]i32{LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_COOKED, LINK_COOKED2, 999}
	for round in 0 ..< NOISE_ROUNDS {
		for g, i in good {
			b := damaged(g)
			switch i {
			case 0:
				context.allocator = context.temp_allocator
				dns_parse(b)
			case 1: parse_greeting(b)
			case 2: parse_diag(b, .TCP, &look)
			case 3: names_packet(&names, b, links[rand.int_max(len(links))], f64(round))
			case 4: parse_nettop(string(b), &look)
			}
			address_parse(string(b))
			visible(string(b), 50)
			hide_secrets(string(b))
		}
		look_clear(&look)
		free_all(context.temp_allocator)
	}
	testing.expect(t, len(names.answers) <= ANSWERS_KEPT && len(names.questions) <= QUESTIONS_KEPT)
}

// ── Looking again and again ──

@(private = "file")
seen_make :: proc(port: u16, out, inn: u64) -> Seen {
	// No program has this number, so the system has nothing to say about it.
	return {local = address_v4(192, 168, 1, 4), remote = address_v4(203, 0, 113, 10), local_port = port, remote_port = 443, pid = 0x7fff_fff0, is_counted = true, out = out, inn = inn}
}

@(test)
only_what_happened_since_ice_looked_is_counted :: proc(t: ^testing.T) {
	m: Monitor
	defer { delete(m.conns); for _, p in m.programs { program_free(p.program); delete(p.flows) }; delete(m.programs); delete(m.icons); ways_free(&m.ways) }
	s := store_make()
	defer store_free(s)
	look: Look
	defer look_free(&look)
	step :: proc(m: ^Monitor, look: ^Look, s: ^Store, now: Moment) {
		events := make([dynamic]Event, context.temp_allocator)
		monitor_compare(m, look, nil, now, &events)
		for e in events do store_apply(s, e)
	}
	look_add(&look, seen_make(1, 1_000, 2_000))
	loop := seen_make(9, 1, 1)
	loop.remote = address_v4(127, 0, 0, 1)
	look_add(&look, loop)
	step(&m, &look, s, 1_000)
	if !testing.expect_value(t, len(s.flows), 1) do return
	old := s.flows[0]
	testing.expect(t, old.was_open && old.out == 0 && old.inn == 0)

	look_clear(&look)
	look_add(&look, seen_make(1, 1_500, 2_000))
	look_add(&look, seen_make(2, 70, 80))
	look.listening[{3, .TCP}] = true
	look_add(&look, seen_make(3, 0, 0))
	step(&m, &look, s, 1_001)
	if !testing.expect_value(t, len(s.flows), 3) do return
	testing.expect(t, old.out == 500 && old.inn == 0)
	fresh := s.flows[1]
	testing.expect(t, !fresh.was_open && fresh.out == 70 && fresh.inn == 80 && !fresh.is_inbound)
	testing.expect(t, s.flows[2].is_inbound)

	look_clear(&look)
	look_add(&look, seen_make(2, 70, 80))
	step(&m, &look, s, 1_002)
	testing.expect(t, old.state == .Closed && old.ended == 1_002 && fresh.state == .Active)
}

@(test)
a_connection_that_outlives_its_program_is_not_counted_twice :: proc(t: ^testing.T) {
	m: Monitor
	defer { delete(m.conns); for _, p in m.programs { program_free(p.program); delete(p.flows) }; delete(m.programs); delete(m.icons); ways_free(&m.ways) }
	s := store_make()
	defer store_free(s)
	look: Look
	defer look_free(&look)
	step :: proc(m: ^Monitor, look: ^Look, s: ^Store, now: Moment, seen: ..Seen) {
		look_clear(look)
		for one in seen do look_add(look, one)
		events := make([dynamic]Event, context.temp_allocator)
		monitor_compare(m, look, nil, now, &events)
		for e in events do store_apply(s, e)
	}
	step(&m, &look, s, 1_000)
	mine := seen_make(1, 100, 1_000)
	mine.inode = 7
	step(&m, &look, s, 1_001, mine)
	// The program is gone. The system still names the connection, but nobody it belongs to.
	left := seen_make(1, 100, 1_200)
	left.pid = 0
	step(&m, &look, s, 1_002, left)
	step(&m, &look, s, 1_003, left)
	if !testing.expect_value(t, len(s.flows), 1) do return
	testing.expect(t, s.flows[0].inn == 1_200 && s.flows[0].program.pid == mine.pid && s.flows[0].state == .Active)
	// One that Ice never saw with a program is still one it saw.
	other := seen_make(2, 5, 5)
	other.pid = 0
	step(&m, &look, s, 1_004, other)
	testing.expect_value(t, len(s.flows), 2)
	testing.expect(t, s.flows[0].state == .Closed && s.flows[1].program.name == UNKNOWN_PROGRAM)
}

// ── What Ice remembers ──

flow_make :: proc(id: u64, at: Moment, path := "/usr/bin/tool", host := "example.com") -> ^Flow {
	f := new(Flow)
	p := new(Program)
	p.path, p.name, p.file_name = strings.clone(path), strings.clone("tool"), strings.clone("tool")
	p.command, p.parents, p.parent = strings.clone("tool --now"), strings.clone("zsh"), strings.clone("zsh")
	f.id, f.program, f.started, f.last_moved = id, p, at, at
	f.host = strings.clone(host)
	f.local, f.remote, f.local_port, f.remote_port = address_v4(192, 168, 1, 4), address_v4(203, 0, 113, 10), 40_000, 443
	return f
}

@(test)
nothing_new_is_kept_while_ice_is_paused :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	store_apply(s, flow_make(1, 100))
	s.is_paused = true
	store_apply(s, flow_make(2, 101))
	store_apply(s, Flow_Moved{1, 102, 5, 5})
	testing.expect(t, len(s.flows) == 1 && s.flows[0].out == 0)
}

@(test)
calls_like_clockwork_are_noticed_and_a_busy_app_is_not :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	for i in 0 ..< 8 do store_apply(s, flow_make(u64(i + 1), 1_000 + f64(i) * 60))
	testing.expect(t, .On_Schedule in s.flows[7].flags)
	testing.expect(t, .On_Schedule not_in s.flows[2].flags)
	busy: [20]Moment
	for &b, i in busy do b = f64(i) * 3
	_, is_busy_regular := schedule_of(busy[:])
	testing.expect(t, !is_busy_regular)
}

@(test)
what_the_reader_called_fine_stays_fine :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	store_mute(s, .Odd_Place, "/tmp/a|b", true)
	folder := folder_make(t)
	defer folder_remove(folder)
	settings_write(folder, s, {1000, 640})
	back := store_make()
	defer store_free(back)
	testing.expect_value(t, settings_read(folder, back), Settings{1000, 640})
	testing.expect(t, store_is_muted(back, .Odd_Place, "/tmp/a|b") && !store_is_muted(back, .Sent_More, "/tmp/a|b"))
}

@(test)
only_programs_in_odd_places_are_pointed_out :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		testing.expect(t, is_odd_place("C:\\Users\\you\\AppData\\Local\\Temp\\updater.exe"))
		testing.expect(t, !is_odd_place("C:\\Program Files\\Mozilla Firefox\\firefox.exe"))
	} else {
		testing.expect(t, is_odd_place("/tmp/.cache/updater") && is_odd_place("/home/you/.hidden"))
		testing.expect(t, !is_odd_place("/usr/bin/curl") && !is_odd_place("/home/you/.local/bin/uv"))
	}
}

@(test)
secrets_on_a_command_line_stay_out :: proc(t: ^testing.T) {
	testing.expect_value(t, hide_secrets("tool --token abc --name x"), "tool --token (hidden) --name x")
	testing.expect_value(t, hide_secrets("tool --password=abc"), "tool --password=(hidden)")
	testing.expect_value(t, hide_secrets("curl https://me:pw@example.com/"), "curl https://(hidden)@example.com/")
}

folder_make :: proc(t: ^testing.T) -> string {
	folder, err := os.make_directory_temp("", "ice-test-*", context.allocator)
	testing.expect(t, err == nil)
	defer delete(folder)
	return strings.concatenate({folder, "/"})
}

folder_remove :: proc(folder: string) { os.remove_all(folder); delete(folder) }

@(test)
time_only_leaves_what_is_old_and_over :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	now := 100 * 86_400.0
	store_apply(s, flow_make(1, now - 9 * 86_400))
	store_apply(s, flow_make(2, now - 9 * 86_400))
	store_apply(s, Flow_Closed{2, now - 8 * 86_400})
	store_apply(s, flow_make(3, now - 3_600))
	store_apply(s, Flow_Closed{3, now - 60})
	store_prune(s, now)
	testing.expect(t, store_flow(s, 1) != nil && store_flow(s, 2) == nil && store_flow(s, 3) != nil)
}

@(test)
this_computer_answers :: proc(t: ^testing.T) {
	look: Look
	defer look_free(&look)
	testing.expect(t, sockets_look(&look))
	facts := process_facts(i32(os.get_pid()), 0, true)
	testing.expectf(t, facts.path != "" && facts.command != "" || ODIN_OS == .Windows && facts.path != "", "%v", facts)
	testing.expect(t, facts.parent > 0 && facts.changed_at > 1e9)
}

@(test)
a_connection_is_seen_with_its_program_and_ports :: proc(t: ^testing.T) {
	door, listen_err := net.listen_tcp({net.IP4_Loopback, 0})
	if !testing.expect(t, listen_err == nil) do return
	defer net.close(door)
	end, _ := net.bound_endpoint(door)
	near, dial_err := net.dial_tcp(end)
	if !testing.expect(t, dial_err == nil) do return
	defer net.close(near)
	far, _, accept_err := net.accept_tcp(door)
	if !testing.expect(t, accept_err == nil) do return
	defer net.close(far)
	bytes: [3_000]u8
	sent, send_err := net.send_tcp(near, bytes[:])
	testing.expect(t, sent == len(bytes) && send_err == nil)
	_, _ = net.recv_tcp(far, bytes[:])
	own, _ := net.bound_endpoint(near)

	look: Look
	defer look_free(&look)
	testing.expect(t, sockets_look(&look))
	testing.expect(t, look.listening[{u16(end.port), .TCP}])
	found := false
	for s in look.seen do if s.local_port == u16(own.port) && s.remote_port == u16(end.port) {
		found = true
		testing.expect_value(t, s.pid, i32(os.get_pid()))
		testing.expect(t, address_is_loopback(s.remote) && s.transport == .TCP)
		if s.is_counted do testing.expectf(t, s.out >= 3_000 && s.out < 3_100 && s.inn < 100, "%d sent, %d received", s.out, s.inn)
	}
	testing.expect(t, found, "the system didn’t list it")
}

@(test)
an_app_has_the_icon_the_system_shows :: proc(t: ^testing.T) {
	path := ""
	when ODIN_OS == .Darwin do path = "/System/Applications/Mail.app/Contents/MacOS/Mail"
	when ODIN_OS == .Windows do path = "C:\\Windows\\explorer.exe"
	if path == "" do return // a Linux without a desktop has none
	icon := icon_load(icon_path(path))
	defer icon_free(icon)
	if !testing.expect(t, icon != nil) do return
	small := icon_scaled(icon, 48)
	seen, colours := 0, 0
	for i := 0; i < len(small); i += 4 do if small[i + 3] > 200 {
		seen += 1
		if small[i] != small[i + 1] || small[i + 1] != small[i + 2] do colours += 1
	}
	testing.expectf(t, seen > 48 * 48 / 4 && colours > 100, "%d of the pixels are there, %d with a colour", seen, colours)
}
