package ice

import "core:encoding/endian"
import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"

// What the filter promises. The policy, the parsers and the clock are stand-ins, so only the filter itself is on trial.

@(private = "file")
Resumed :: struct { id: u64, verdict: Open_Verdict, is_read: bool }

@(private = "file")
Bench :: struct {
	filter:                ^Flow_Filter,
	events:                [dynamic]Event,
	asks:                  [dynamic]Ask,
	ended, let_go, cut:    [dynamic]u64,
	resumed:               [dynamic]Resumed,
	program:               Program,
	next:                  u64,
}

// The real ones, but for the programs, which aren’t on this computer, and QUIC: "QUIC" and a name stands for a whole
// greeting, "QUI" for half of one.
filter_readers_for_tests :: proc() -> Filter_Readers {
	r := filter_readers()
	r.identify = proc(program: ^Program, only_signer: bool) {}
	r.quic = proc(r: ^Quic_Reader, datagram: []u8) -> (hello: ^Hello, wants_more: bool) {
		if string(datagram) == "QUI" do return nil, true
		if !strings.has_prefix(string(datagram), "QUIC") do return nil, false
		return new_clone(Hello{name = strings.clone(string(datagram[4:]))}), false
	}
	return r
}

@(private = "file")
bench_make :: proc(mode := Firewall_Mode.Watch, rules: []Rule = nil) -> ^Bench {
	b := new(Bench)
	b.program = {path = "/opt/app", name = "app", pid = 100}
	b.next = 1
	b.filter = filter_make({
		data = b,
		tells = proc(data: rawptr, event: Event) { append(&(cast(^Bench)data).events, event) },
		asks = proc(data: rawptr, ask: Ask) { append(&(cast(^Bench)data).asks, ask) },
		ask_ends = proc(data: rawptr, id: u64) { append(&(cast(^Bench)data).ended, id) },
		resumes = proc(data: rawptr, id: u64, verdict: Open_Verdict, is_read: bool) { append(&(cast(^Bench)data).resumed, Resumed{id, verdict, is_read}) },
		lets_go = proc(data: rawptr, id: u64) { append(&(cast(^Bench)data).let_go, id) },
		cuts = proc(data: rawptr, id: u64) { append(&(cast(^Bench)data).cut, id) },
	}, filter_readers_for_tests())
	bench_use(b, mode, rules)
	return b
}

@(private = "file")
bench_free :: proc(b: ^Bench) {
	filter_free(b.filter)
	bench_clear(b)
	delete(b.events); delete(b.asks); delete(b.ended); delete(b.let_go); delete(b.cut); delete(b.resumed)
	free(b)
}

@(private = "file")
bench_clear :: proc(b: ^Bench) {
	for e in b.events do event_free(e)
	for &a in b.asks do wire_free(&a)
	clear(&b.events); clear(&b.asks); clear(&b.ended); clear(&b.let_go); clear(&b.cut); clear(&b.resumed)
}

// The same bytes as they come over the line, so the filter owns all of it.
@(private = "file")
owned :: proc(value: $T) -> T {
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, value)
	copied, _ := wire_take(T, bytes[:])
	return copied
}

@(private = "file")
bench_use :: proc(b: ^Bench, mode: Firewall_Mode, rules: []Rule = nil, reading: Reading_Policy = {}, can_read := false, at := 0.0) {
	reading := reading
	if !can_read do reading.reads_plain = true
	filter_use(b.filter, {owned(Firewall_Policy{mode = mode, rules = rules}), owned(reading), can_read}, at, 1000 + at)
}

@(private = "file")
blocks :: proc(site := "", path := "", address := "") -> Rule {
	return {id = 1, name = fmt.tprintf("Block %s%s%s", site, path, address), is_on = true, action = .Block, site = site, path = path, address = address}
}

@(private = "file")
allows :: proc(site := "", path := "") -> Rule { return {id = 2, name = "Allow", is_on = true, action = .Allow, site = site, path = path} }

@(private = "file")
start_of :: proc(b: ^Bench, remote := "93.184.216.34", port := u16(443), transport := Transport.TCP, host := "", path := "/opt/app", is_inbound := false) -> Filter_Start {
	address, _ := address_parse(remote)
	b.program.path = path
	b.next += 1
	return {id = b.next, program = &b.program, host = host, local = address_v4(192, 168, 1, 2), local_port = 50_000, remote = address, remote_port = port, transport = transport, is_inbound = is_inbound}
}

@(private = "file")
opens :: proc(b: ^Bench, s: Filter_Start, at := 0.0) -> Open_Verdict {
	verdict, _ := filter_open(b.filter, s, at, 1000 + at)
	return verdict
}

// The handshake message of a ClientHello. `padding` makes it as long as one with post-quantum keys.
@(private = "file")
hello_bytes :: proc(name: string, padding := 0) -> []u8 {
	u16_put :: proc(to: ^[dynamic]u8, v: int) { append(to, u8(v >> 8), u8(v)) }
	extensions := make([dynamic]u8, context.temp_allocator)
	if padding > 0 {
		u16_put(&extensions, 0x33); u16_put(&extensions, padding)
		for _ in 0 ..< padding do append(&extensions, 0xab)
	}
	u16_put(&extensions, 0); u16_put(&extensions, len(name) + 5); u16_put(&extensions, len(name) + 3)
	append(&extensions, 0)
	u16_put(&extensions, len(name))
	append(&extensions, name)
	body := make([dynamic]u8, context.temp_allocator)
	append(&body, 3, 3)
	for _ in 0 ..< 32 do append(&body, 7)
	append(&body, 0, 0, 4, 0x13, 1, 0x13, 2, 1, 0)
	u16_put(&body, len(extensions))
	append(&body, ..extensions[:])
	all := make([dynamic]u8, context.temp_allocator)
	append(&all, 1, u8(len(body) >> 16), u8(len(body) >> 8), u8(len(body)))
	append(&all, ..body[:])
	return all[:]
}

// Wrapped in TLS records of at most `size` bytes.
@(private = "file")
records :: proc(message: []u8, size := 16_384) -> []u8 {
	all := make([dynamic]u8, context.temp_allocator)
	for rest := message; len(rest) > 0; {
		n := min(size, len(rest))
		append(&all, 0x16, 3, 1, u8(n >> 8), u8(n))
		append(&all, ..rest[:n])
		rest = rest[n:]
	}
	return all[:]
}

// Sends in pieces as an app would. How many bytes had left the computer when the end was known.
@(private = "file")
sends :: proc(b: ^Bench, id: u64, bytes: []u8, piece := max(int), at := 0.0) -> (verdict: Data_Verdict, passed: int) {
	for from := 0; from < len(bytes); {
		to := from + min(piece, len(bytes) - from)
		verdict = filter_sent(b.filter, id, bytes[from:to], from, at, 1000 + at)
		from = to
		switch verdict {
		case .Allow: return verdict, len(bytes)
		case .Drop: return
		case .Hold:
		case .Pass: passed = to
		}
	}
	return
}

@(private = "file")
Seen_Events :: struct { flows, blocked, closed: int, out, inn: u64, host, blocked_by: string, is_switched: bool }

@(private = "file")
seen :: proc(b: ^Bench) -> (s: Seen_Events) {
	for event in b.events do #partial switch e in event {
	case ^Flow:
		s.flows += 1
		s.host = e.host
		if e.state == .Blocked { s.blocked += 1; s.blocked_by, s.is_switched = e.blocked_by, e.is_switched }
	case Flow_Moved: s.out += e.out; s.inn += e.inn
	case Flow_Closed: s.closed += 1
	case Flow_Named: s.host = e.host
	case Flow_Greeted: s.host = e.hello.name
	case Flow_Blocked: s.blocked += 1; s.blocked_by, s.is_switched = e.by, e.is_switched
	}
	return
}

// ── Watching ──

@(test)
while_only_watching_nothing_is_dropped_paused_or_held_back :: proc(t: ^testing.T) {
	b := bench_make(.Watch, {blocks(site = "blocked.example"), blocks(path = "/opt/app"), blocks(address = "93.184.216.34")})
	defer bench_free(b)
	filter_somebody(b.filter, true, 0, 1000)
	bytes := records(hello_bytes("blocked.example", 6_000))
	for size in ([]int{1, 7, 500, 1_460, max(int)}) {
		s := start_of(b, host = "blocked.example")
		testing.expect_value(t, opens(b, s), Open_Verdict.Look)
		for from := 0; from < len(bytes); {
			to := from + min(size, len(bytes) - from)
			verdict := filter_sent(b.filter, s.id, bytes[from:to], from, 0, 1000)
			testing.expect(t, verdict == .Pass || verdict == .Allow)
			from = verdict == .Allow ? len(bytes) : to
		}
	}
	testing.expect(t, len(b.asks) == 0 && b.filter.blocked == 0 && seen(b).blocked == 0)
	testing.expect(t, b.filter.next_due == 0)
}

@(test)
incoming_connections_calls_and_games_pass_at_once :: proc(t: ^testing.T) {
	for mode in ([]Firewall_Mode{.Watch, .Ask, .Rules}) {
		b := bench_make(mode)
		defer bench_free(b)
		filter_somebody(b.filter, true, 0, 1000)
		testing.expect_value(t, opens(b, start_of(b, port = 51_820, transport = .UDP)), Open_Verdict.Allow)
		testing.expect_value(t, opens(b, start_of(b, transport = .UDP)), Open_Verdict.Allow)
		testing.expect_value(t, opens(b, start_of(b, port = 22, is_inbound = true)), Open_Verdict.Allow)
		testing.expect_value(t, len(b.asks), 0)
	}
}

@(test)
bytes_are_counted_once_whether_they_were_shown_first_or_reported_later :: proc(t: ^testing.T) {
	b := bench_make()
	defer bench_free(b)
	s := start_of(b)
	opens(b, s)
	bytes := records(hello_bytes("api.example.com"))
	sends(b, s.id, bytes)
	testing.expect_value(t, seen(b).host, "api.example.com")
	filter_moved(b.filter, s.id, u64(len(bytes)), 0, 1001)
	filter_moved(b.filter, s.id, 5_000, 90_000, 1002)
	filter_moved(b.filter, s.id, 5_000, 90_000, 1003)
	filter_closed(b.filter, s.id, 5_100, 90_500, 1004)
	filter_closed(b.filter, s.id, 5_100, 90_500, 1004)
	all := seen(b)
	testing.expect(t, all.out == 5_100 && all.inn == 90_500 && all.closed == 1 && b.filter.open == 0)
}

@(test)
what_moved_before_ice_was_there_is_not_counted :: proc(t: ^testing.T) {
	b := bench_make(.Rules)
	defer bench_free(b)
	s := start_of(b)
	s.was_open = true
	testing.expect_value(t, opens(b, s), Open_Verdict.Allow)
	filter_skip(b.filter, s.id, 1_000, 2_000)
	filter_moved(b.filter, s.id, 1_010, 2_020, 1001)
	testing.expect(t, seen(b).out == 10 && seen(b).inn == 20 && b.events[0].(^Flow).was_open)
}

// ── Rules ──

@(test)
a_blocked_app_address_or_name_is_stopped_before_anything_leaves :: proc(t: ^testing.T) {
	b := bench_make(.Rules, {blocks(path = "/opt/bad"), blocks(address = "203.0.113.0/24"), blocks(site = "tracker.example")})
	defer bench_free(b)
	testing.expect_value(t, opens(b, start_of(b, path = "/opt/bad")), Open_Verdict.Drop)
	testing.expect_value(t, opens(b, start_of(b, "203.0.113.9")), Open_Verdict.Drop)
	testing.expect_value(t, opens(b, start_of(b, "::ffff:203.0.113.9")), Open_Verdict.Drop)
	testing.expect_value(t, opens(b, start_of(b, host = "cdn.tracker.example")), Open_Verdict.Drop)
	testing.expect_value(t, opens(b, start_of(b)), Open_Verdict.Look)
	testing.expect(t, b.filter.blocked == 4 && seen(b).blocked == 4 && b.filter.open == 1)
	for e in b.events[:4] do testing.expect(t, e.(^Flow).ended > 0 && e.(^Flow).blocked_by != "")
}

@(test)
a_blocked_name_is_found_however_the_app_cuts_its_first_bytes :: proc(t: ^testing.T) {
	Case :: struct { padding, record: int }
	for size in ([]int{1, 2, 3, 5, 6, 64, 1_460, 4_096, max(int)}) do for c in ([]Case{{0, 16_384}, {1_200, 16_384}, {9_000, 16_384}, {300, 40}, {30_000, 4_000}}) {
		b := bench_make(.Rules, {blocks(site = "tracker.example")})
		defer bench_free(b)
		s := start_of(b)
		opens(b, s)
		bytes := records(hello_bytes("a.tracker.example", c.padding), c.record)
		if size < 64 && len(bytes) > 5_000 do continue // byte by byte takes long and shows nothing new
		verdict, passed := sends(b, s.id, bytes, size)
		testing.expectf(t, verdict == .Drop && passed == 0, "pieces of %d, padding %d, records of %d: %v after %d", size, c.padding, c.record, verdict, passed)
		testing.expect(t, seen(b).blocked == 1 && b.filter.open == 0)
	}
}

@(test)
a_name_that_isnt_blocked_passes_however_it_is_cut :: proc(t: ^testing.T) {
	for size in ([]int{1, 3, 700, max(int)}) {
		b := bench_make(.Rules, {blocks(site = "tracker.example")})
		defer bench_free(b)
		s := start_of(b)
		opens(b, s)
		verdict, _ := sends(b, s.id, records(hello_bytes("fine.example", 900), 400), size)
		testing.expect_value(t, verdict, Data_Verdict.Allow)
		testing.expect_value(t, seen(b).host, "fine.example")
	}
}

@(test)
a_plain_request_is_checked_by_its_host_header :: proc(t: ^testing.T) {
	for size in ([]int{1, 4, 9, 40, max(int)}) do for host in ([]string{"tracker.example", "TRACKER.example:8080", "a.tracker.example"}) {
		b := bench_make(.Rules, {blocks(site = "tracker.example")})
		defer bench_free(b)
		// The address was looked up under another name, so only the header tells.
		s := start_of(b, port = 80, host = "innocent.example")
		opens(b, s)
		request := fmt.tprintf("GET / HTTP/1.1\r\nUser-Agent: test\r\nHost: %s\r\nAccept: */*\r\n\r\n", host)
		verdict, passed := sends(b, s.id, transmute([]u8)request, size)
		testing.expectf(t, verdict == .Drop && passed == 0, "%s in pieces of %d", host, size)
		for e in b.events do if _, is_read := e.(Flow_Read); is_read do testing.fail(t)
	}
}

@(test)
other_protocols_are_not_held_back_while_rules_are_enforced :: proc(t: ^testing.T) {
	for start in ([]string{"SSH-2.0-OpenSSH_9.9\r\n", "EHLO mail\r\n", "\x00\x00\x00\x04", "x", "\x16\x04", "GOT IT"}) {
		b := bench_make(.Rules, {blocks(site = "tracker.example")})
		defer bench_free(b)
		s := start_of(b, port = 22)
		opens(b, s)
		testing.expectf(t, filter_sent(b.filter, s.id, transmute([]u8)start, 0, 0, 1000) == .Allow, "%q", start)
	}
}

@(test)
lockdown_lets_out_only_what_a_rule_allows_and_the_name_has_to_stay_the_same :: proc(t: ^testing.T) {
	b := bench_make(.Lockdown, {allows(site = "good.example")})
	defer bench_free(b)
	testing.expect(t, opens(b, start_of(b, "192.168.1.9")) != .Drop && opens(b, start_of(b, "::ffff:192.168.1.9")) != .Drop)
	testing.expect_value(t, opens(b, start_of(b, transport = .UDP)), Open_Verdict.Drop)
	good, liar := start_of(b, host = "good.example"), start_of(b, host = "good.example")
	testing.expect(t, opens(b, good) == .Look && opens(b, liar) == .Look)
	yes, _ := sends(b, good.id, records(hello_bytes("good.example")))
	no, passed := sends(b, liar.id, records(hello_bytes("evil.example")))
	testing.expect(t, yes == .Allow && no == .Drop && passed == 0)
}

// Without a lookup nobody knows the name when a connection opens. Its greeting says it, and stays here until it did.
@(test)
in_lockdown_an_unknown_name_may_reach_the_server_and_say_nothing :: proc(t: ^testing.T) {
	b := bench_make(.Lockdown, {allows(site = "good.example")})
	defer bench_free(b)
	good, evil, mute, slow := start_of(b), start_of(b), start_of(b, port = 22), start_of(b)
	for s in ([]Filter_Start{good, evil, mute, slow}) do testing.expect_value(t, opens(b, s), Open_Verdict.Look)
	yes, _ := sends(b, good.id, records(hello_bytes("good.example")), 100)
	no, passed := sends(b, evil.id, records(hello_bytes("evil.example")), 100)
	testing.expect(t, yes == .Allow && no == .Drop && passed == 0)
	testing.expect_value(t, filter_sent(b.filter, mute.id, transmute([]u8)string("SSH-2.0\r\n"), 0, 0, 1000), Data_Verdict.Drop)
	// One that never gets to its name isn't let go of either.
	testing.expect_value(t, filter_sent(b.filter, slow.id, {0x16, 3}, 0, 0, 1000), Data_Verdict.Hold)
	filter_wake(b.filter, 1, 1001)
	testing.expect(t, len(b.let_go) == 0 && slice.equal(b.cut[:], []u64{slow.id}) && b.filter.open == 1)
	// With nothing that could allow it, it doesn't even open.
	bench_use(b, .Lockdown)
	testing.expect_value(t, opens(b, start_of(b)), Open_Verdict.Drop)
}

@(test)
changed_rules_cut_what_is_open :: proc(t: ^testing.T) {
	b := bench_make(.Rules)
	defer bench_free(b)
	named, other, waiting := start_of(b), start_of(b), start_of(b)
	for s in ([]Filter_Start{named, other, waiting}) do opens(b, s)
	sends(b, named.id, records(hello_bytes("tracker.example")))
	sends(b, other.id, records(hello_bytes("fine.example")))
	bench_use(b, .Rules, {blocks(site = "tracker.example")})
	testing.expect(t, slice.equal(b.cut[:], []u64{named.id}) && seen(b).blocked == 1 && b.filter.open == 2)
	// The one that hasn't said its name yet is still checked by it.
	verdict, _ := sends(b, waiting.id, records(hello_bytes("tracker.example")))
	testing.expect_value(t, verdict, Data_Verdict.Drop)
	bench_use(b, .Lockdown)
	testing.expect(t, slice.contains(b.cut[:], other.id) && b.filter.open == 0)
	// Only watching never cuts anything.
	last := start_of(b)
	bench_use(b, .Watch, {blocks(path = "/opt/app")})
	opens(b, last)
	bench_use(b, .Watch, {blocks(path = "/opt/app")})
	testing.expect_value(t, len(b.cut), 2)
}

@(test)
a_signature_is_only_asked_for_when_a_rule_needs_it :: proc(t: ^testing.T) {
	@(static) asked: int
	asked = 0
	b := bench_make(.Lockdown)
	defer bench_free(b)
	b.filter.readers.identify = proc(p: ^Program, only_signer: bool) {
		asked += only_signer ? 1 : 100
		p.signer = p.path == "/opt/genuine" ? {kind = .Developer, team = strings.clone("GOOD")} : {kind = .Ad_Hoc}
	}
	rule := allows(path = "/opt/genuine")
	forged := allows(path = "/tmp/forged")
	rule.signer, forged.signer = {kind = .Team, team = "GOOD"}, {kind = .Team, team = "GOOD"}
	bench_use(b, .Lockdown, {rule, forged})
	testing.expect_value(t, opens(b, start_of(b, path = "/opt/other")), Open_Verdict.Drop)
	testing.expect_value(t, asked, 0)
	testing.expect_value(t, opens(b, start_of(b, path = "/tmp/forged")), Open_Verdict.Drop)
	testing.expect_value(t, opens(b, start_of(b, path = "/opt/genuine")), Open_Verdict.Look)
	testing.expect_value(t, asked, 2)
}

// ── Lookups ──

@(private = "file")
dns_answer :: proc(name: string, address: [4]u8) -> []u8 {
	address := address
	out := make([dynamic]u8, context.temp_allocator)
	append(&out, 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
	rest := name
	for label in strings.split_iterator(&rest, ".") { append(&out, u8(len(label))); append(&out, label) }
	append(&out, 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4)
	append(&out, ..address[:])
	return out[:]
}

@(test)
an_answer_to_a_lookup_names_the_connections_that_follow_also_over_tcp_in_pieces :: proc(t: ^testing.T) {
	for transport in Transport {
		b := bench_make()
		defer bench_free(b)
		lookup := start_of(b, "192.168.1.1", 53, transport)
		testing.expect_value(t, opens(b, lookup), Open_Verdict.Look)
		query := []u8{0, 29, 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3}
		testing.expect_value(t, filter_sent(b.filter, lookup.id, query, 0, 0, 1000), Data_Verdict.Allow)
		answer := dns_answer("www.example.com", {93, 184, 216, 34})
		if transport == .TCP {
			whole := make([]u8, len(answer) + 2, context.temp_allocator)
			endian.unchecked_put_u16be(whole, u16(len(answer)))
			copy(whole[2:], answer)
			filter_received(b.filter, lookup.id, whole[:1], 0, 1000)
			filter_received(b.filter, lookup.id, whole[1:9], 1, 1000)
			testing.expect_value(t, len(b.events), 2)
			filter_received(b.filter, lookup.id, whole[5:], 5, 1000) // some of it again
			filter_received(b.filter, lookup.id, whole, 0, 1000)
		} else {
			filter_received(b.filter, lookup.id, answer, 0, 1000)
		}
		asked, is_asked := b.events[len(b.events) - 1].(Flow_Asked)
		testing.expect(t, is_asked && asked.question.answers[0].value == "93.184.216.34")
		opens(b, start_of(b))
		testing.expect_value(t, seen(b).host, "www.example.com")
		testing.expect_value(t, b.events[len(b.events) - 1].(^Flow).lookup.addresses, 1)
	}
}

@(test)
a_program_gets_the_name_it_looked_up_itself :: proc(t: ^testing.T) {
	b := bench_make(.Rules, {blocks(site = "ads.example")})
	defer bench_free(b)
	mine := Program{path = "/opt/app"}
	server := address_v4(127, 0, 0, 53)
	filter_heard(b.filter, dns_answer("fine.example", {93, 184, 216, 34}), server, 999, 1000, lookup_app(&mine))
	// Somebody else asked for another site that lives at the same address. That is no reason to stop this one.
	other := Program{path = "/opt/other"}
	filter_heard(b.filter, dns_answer("ads.example", {93, 184, 216, 34}), server, 999, 1000, lookup_app(&other))
	testing.expect_value(t, opens(b, start_of(b)), Open_Verdict.Look)
	testing.expect_value(t, seen(b).host, "fine.example")
	testing.expect_value(t, opens(b, start_of(b, path = "/opt/other")), Open_Verdict.Drop)
	// An hour later the address can be anybody's.
	testing.expect(t, lookups_find(&b.filter.lookups, address_v4(93, 184, 216, 34), 0, 1000 + 86_401) == nil)
}

@(test)
greetings_and_requests_on_the_port_for_lookups_are_checked_by_name :: proc(t: ^testing.T) {
	for piece in ([]int{7, max(int)}) {
		b := bench_make(.Rules, {blocks(site = "blocked.example")})
		defer bench_free(b)
		secure, plain, fine := start_of(b, "198.51.100.53", 53), start_of(b, "198.51.100.53", 53), start_of(b, "198.51.100.53", 53)
		for s in ([]Filter_Start{secure, plain, fine}) do opens(b, s)
		a, a_passed := sends(b, secure.id, records(hello_bytes("sub.blocked.example")), piece)
		c, c_passed := sends(b, plain.id, transmute([]u8)string("GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n"), piece)
		d, _ := sends(b, fine.id, records(hello_bytes("ok.example")), piece)
		testing.expect(t, a == .Drop && a_passed == 0 && c == .Drop && c_passed == 0 && d == .Allow)
	}
}

// ── Holding back ──

@(test)
first_bytes_are_let_go_after_a_quarter_of_a_second_and_the_rules_are_still_asked :: proc(t: ^testing.T) {
	for host in ([]string{"fine.example", "blocked.example"}) {
		b := bench_make(.Rules, {blocks(site = "blocked.example")})
		defer bench_free(b)
		s := start_of(b)
		opens(b, s)
		bytes := records(hello_bytes(host, 900))
		for i in 0 ..< 254 do testing.expect_value(t, filter_sent(b.filter, s.id, bytes[i:i + 1], i, 0, 1000), Data_Verdict.Hold)
		testing.expect_value(t, b.filter.next_due, LONGEST_HOLD)
		filter_wake(b.filter, 0.2, 1000.2)
		testing.expect_value(t, len(b.let_go), 0)
		filter_wake(b.filter, 0.25, 1000.25)
		testing.expect(t, slice.equal(b.let_go[:], []u64{s.id}) && b.filter.next_due == 0)
		// From here on nothing waits, up to the piece that says where it goes.
		at, last := 254, Data_Verdict.Pass
		for ; at < len(bytes); at += 1 {
			last = filter_sent(b.filter, s.id, bytes[at:at + 1], at, 3, 1003)
			if last != .Pass do break
		}
		testing.expect_value(t, last, host == "fine.example" ? Data_Verdict.Allow : .Drop)
		testing.expect(t, at < len(bytes), "the greeting was complete before the rule was asked")
		filter_wake(b.filter, 60, 1060)
		testing.expect_value(t, len(b.let_go), 1)
	}
}

@(test)
going_back_to_watching_lets_go_of_what_is_held :: proc(t: ^testing.T) {
	b := bench_make(.Rules, {blocks(site = "x.example")})
	defer bench_free(b)
	s := start_of(b)
	opens(b, s)
	testing.expect_value(t, filter_sent(b.filter, s.id, {0x16, 3}, 0, 0, 1000), Data_Verdict.Hold)
	bench_use(b, .Watch)
	testing.expect(t, slice.equal(b.let_go[:], []u64{s.id}))
	testing.expect_value(t, filter_sent(b.filter, s.id, {1}, 2, 0, 1000), Data_Verdict.Pass)
}

// ── Questions ──

@(test)
ice_asks_once_and_one_answer_is_enough_for_the_same_app_place_and_port :: proc(t: ^testing.T) {
	b := bench_make(.Ask)
	defer bench_free(b)
	testing.expect(t, opens(b, start_of(b)) != .Pause) // nobody there to answer
	filter_somebody(b.filter, true, 0, 1000)
	first, second := start_of(b, host = "new.example"), start_of(b, host = "new.example")
	testing.expect(t, opens(b, first) == .Pause && opens(b, second) == .Pause)
	testing.expect(t, len(b.asks) == 2 && b.asks[0].host == "new.example" && b.asks[0].flow == first.id && b.asks[0].expires_at == 1008)
	filter_answer(b.filter, first.id, true, 1, 1001)
	testing.expect(t, len(b.resumed) == 2 && len(b.ended) == 2)
	for r in b.resumed do testing.expect_value(t, r.verdict, Open_Verdict.Look)
	testing.expect(t, opens(b, start_of(b, host = "new.example"), 200) != .Pause)
	testing.expect_value(t, opens(b, start_of(b, host = "new.example"), 400), Open_Verdict.Pause)
	testing.expect(t, opens(b, start_of(b, "192.168.1.9")) != .Pause)
}

@(test)
a_no_drops_the_connection_and_it_shows_up_as_blocked :: proc(t: ^testing.T) {
	b := bench_make(.Ask)
	defer bench_free(b)
	filter_somebody(b.filter, true, 0, 1000)
	s := start_of(b)
	opens(b, s)
	filter_answer(b.filter, s.id, false, 2, 1002)
	testing.expect(t, len(b.resumed) == 1 && b.resumed[0].verdict == .Drop && seen(b).blocked == 1 && b.filter.blocked == 1 && b.filter.open == 0)
	filter_answer(b.filter, s.id, true, 2, 1002)
	testing.expect_value(t, len(b.resumed), 1)
}

@(test)
without_an_answer_the_connection_goes_on_by_itself :: proc(t: ^testing.T) {
	b := bench_make(.Ask)
	defer bench_free(b)
	filter_somebody(b.filter, true, 0, 1000)
	s := start_of(b)
	opens(b, s)
	testing.expect_value(t, b.filter.next_due, ASK_SECONDS)
	filter_wake(b.filter, 7, 1007)
	testing.expect_value(t, len(b.resumed), 0)
	filter_wake(b.filter, 8, 1008)
	testing.expect(t, len(b.resumed) == 1 && b.resumed[0].verdict == .Look && slice.equal(b.ended[:], []u64{s.id}))
	// It doesn't wait again each time it tries.
	testing.expect(t, opens(b, start_of(b), 9) != .Pause)
}

@(test)
other_rules_while_a_question_is_open_dont_let_the_connection_through :: proc(t: ^testing.T) {
	for mode in ([]Firewall_Mode{.Lockdown, .Rules, .Ask}) {
		b := bench_make(.Ask)
		defer bench_free(b)
		filter_somebody(b.filter, true, 0, 1000)
		s, other := start_of(b, host = "new.example"), start_of(b, host = "another.example")
		opens(b, s); opens(b, other)
		bench_use(b, mode, {blocks(site = "new.example")}, at = 1)
		resumed := 0
		for r in b.resumed do if r.id == s.id { resumed += 1; testing.expect_value(t, r.verdict, Open_Verdict.Drop) }
		testing.expect_value(t, resumed, 1)
		testing.expect_value(t, len(b.resumed), mode == .Ask ? 1 : 2)
	}
}

@(test)
questions_end_when_the_window_or_the_app_goes_away_or_the_filter_stops :: proc(t: ^testing.T) {
	b := bench_make(.Ask)
	defer bench_free(b)
	filter_somebody(b.filter, true, 0, 1000)
	first, second, third := start_of(b), start_of(b, "93.184.216.35"), start_of(b, "93.184.216.36")
	opens(b, first)
	filter_somebody(b.filter, false, 0, 1000)
	testing.expect(t, len(b.resumed) == 1 && b.resumed[0].verdict == .Look)
	filter_somebody(b.filter, true, 0, 1000)
	opens(b, second); opens(b, third)
	filter_closed(b.filter, second.id, 0, 0, 1000)
	testing.expect(t, len(b.resumed) == 1 && slice.contains(b.ended[:], second.id))
	filter_stop(b.filter, 1000)
	testing.expect(t, len(b.resumed) == 2 && b.resumed[1] == {third.id, .Allow, false} && b.filter.open == 0)
	// What had begun is over for Ice, and what was only asked about never was one.
	testing.expect(t, seen(b).flows == 2 && seen(b).closed == 2)
}

// Where the system can't hold a connection, the first try is refused before anybody is asked.
@(test)
a_try_that_was_refused_already_is_only_shown_when_the_answer_is_no :: proc(t: ^testing.T) {
	for allows in ([]bool{true, false}) {
		b := bench_make(.Ask)
		defer bench_free(b)
		filter_somebody(b.filter, true, 0, 1000)
		s := start_of(b)
		s.is_refused = true
		testing.expect_value(t, opens(b, s), Open_Verdict.Pause)
		filter_answer(b.filter, s.id, allows, 2, 1002)
		testing.expect(t, len(b.resumed) == 1 && b.resumed[0].verdict == (allows ? .Allow : .Drop) && b.filter.open == 0)
		testing.expect(t, seen(b).flows == (allows ? 0 : 1) && seen(b).blocked == (allows ? 0 : 1))
		// After a yes the next try passes. A no counts once, as everywhere.
		s.id += 1
		testing.expect_value(t, opens(b, s, 3), allows ? Open_Verdict.Allow : .Pause)
	}
}

// ── HTTP/3, and reading along ──

@(private = "file")
READS :: Reading_Policy{is_on = true, paths = {"/opt/app"}, except = {"icloud.com"}}

@(test)
http3_is_turned_away_only_for_what_is_read :: proc(t: ^testing.T) {
	b := bench_make()
	defer bench_free(b)
	policy := READS
	bench_use(b, .Watch, reading = policy, can_read = true)
	testing.expect_value(t, opens(b, start_of(b, transport = .UDP, host = "api.example.com")), Open_Verdict.Allow)
	policy.turns_http3 = true
	bench_use(b, .Watch, reading = policy, can_read = true)
	testing.expect_value(t, opens(b, start_of(b, transport = .UDP, host = "api.example.com")), Open_Verdict.Drop)
	testing.expect(t, seen(b).is_switched && seen(b).blocked_by == HTTP3_REASON && b.filter.blocked == 0)
	testing.expect_value(t, opens(b, start_of(b, transport = .UDP, host = "gateway.icloud.com")), Open_Verdict.Allow)
	testing.expect_value(t, opens(b, start_of(b, transport = .UDP, path = "/opt/other")), Open_Verdict.Allow)
	// Its name isn't known yet, so the greeting has to say it. It can come in two pieces.
	unknown, spared := start_of(b, transport = .UDP), start_of(b, "17.253.144.10", transport = .UDP)
	testing.expect(t, opens(b, unknown) == .Look && opens(b, spared) == .Look)
	testing.expect_value(t, filter_sent(b.filter, unknown.id, transmute([]u8)string("QUI"), 0, 0, 1000), Data_Verdict.Pass)
	testing.expect_value(t, filter_sent(b.filter, unknown.id, transmute([]u8)string("QUICapi.example.com"), 0, 0, 1000), Data_Verdict.Drop)
	testing.expect_value(t, filter_sent(b.filter, spared.id, transmute([]u8)string("QUICcaldav.icloud.com"), 0, 0, 1000), Data_Verdict.Allow)
	testing.expect(t, b.filter.blocked == 0 && seen(b).is_switched)
	// Nobody is there to read, so nothing is turned away.
	bench_use(b, .Watch, reading = policy)
	testing.expect_value(t, opens(b, start_of(b, transport = .UDP, host = "api.example.com")), Open_Verdict.Allow)
}

@(test)
names_in_http3_are_checked_when_the_reader_wants_that :: proc(t: ^testing.T) {
	b := bench_make()
	defer bench_free(b)
	bench_use(b, .Rules, {blocks(site = "video.example")}, {names_in_http3 = true}, true)
	blocked, fine, noise := start_of(b, transport = .UDP), start_of(b, transport = .UDP), start_of(b, transport = .UDP)
	for s in ([]Filter_Start{blocked, fine, noise}) do testing.expect_value(t, opens(b, s), Open_Verdict.Look)
	testing.expect_value(t, filter_sent(b.filter, blocked.id, transmute([]u8)string("QUICvideo.example"), 0, 0, 1000), Data_Verdict.Drop)
	testing.expect_value(t, filter_sent(b.filter, fine.id, transmute([]u8)string("QUICfine.example"), 0, 0, 1000), Data_Verdict.Allow)
	testing.expect_value(t, filter_sent(b.filter, noise.id, transmute([]u8)string("QUI"), 0, 0, 1000), Data_Verdict.Pass)
	for _ in 0 ..< 2 do filter_sent(b.filter, noise.id, transmute([]u8)string("QUI"), 0, 0, 1000)
	testing.expect_value(t, filter_sent(b.filter, noise.id, transmute([]u8)string("QUI"), 0, 0, 1000), Data_Verdict.Allow)
}

@(test)
only_what_the_reader_chose_is_read_along_and_a_rule_still_stops_it :: proc(t: ^testing.T) {
	b := bench_make()
	defer bench_free(b)
	bench_use(b, .Rules, {blocks(site = "tracker.example")}, READS, true)
	is_read :: proc(b: ^Bench, s: Filter_Start) -> bool { _, yes := filter_open(b.filter, s, 0, 1000); return yes }
	s := start_of(b)
	testing.expect(t, is_read(b, s))
	verdict, passed := sends(b, s.id, records(hello_bytes("tracker.example", 500)), 200)
	testing.expect(t, verdict == .Drop && passed == 0 && seen(b).blocked == 1)
	testing.expect(t, !is_read(b, start_of(b, path = "/opt/other")))
	for other in ([]Filter_Start{start_of(b, port = 22), start_of(b, transport = .UDP), start_of(b, is_inbound = true), start_of(b, "127.0.0.1", 3_000), start_of(b, "::1", 3_000), start_of(b, host = "icloud.com")}) {
		testing.expect(t, !is_read(b, other))
	}
}

// ── Many ──

@(test)
whatever_comes_in_every_connection_starts_once_ends_once_and_leaves_nothing_behind :: proc(t: ^testing.T) {
	context.random_generator = rand.default_random_generator()
	b := bench_make(.Ask)
	defer bench_free(b)
	filter_somebody(b.filter, true, 0, 1000)
	starts, ends: map[u64]int
	defer { delete(starts); delete(ends) }
	open: [dynamic]u64
	defer delete(open)
	good := records(hello_bytes("tracker.example", 700))
	now := 0.0
	for round in 0 ..< 30_000 {
		now += rand.float64() * 0.05
		switch rand.int_max(12) {
		case 0 ..= 3:
			s := start_of(b, fmt.tprintf("93.184.%d.%d", rand.int_max(4), 1 + rand.int_max(200)), rand.float64() < 0.2 ? 53 : 443, rand.choice([]Transport{.TCP, .TCP, .UDP}), path = rand.choice([]string{"/a", "/b"}), is_inbound = rand.float64() < 0.1)
			if opens(b, s, now) != .Drop do append(&open, s.id)
		case 4 ..= 7:
			if len(open) == 0 do continue
			id := rand.choice(open[:])
			from := rand.int_max(len(good))
			bytes := slice.clone(good[from:from + rand.int_max(len(good) - from) + 1], context.temp_allocator)
			if rand.float64() < 0.3 do bytes[rand.int_max(len(bytes))] = u8(rand.uint32())
			if rand.float64() < 0.5 do filter_sent(b.filter, id, bytes, rand.float64() < 0.5 ? 0 : from, now, 1000 + now)
			else do filter_received(b.filter, id, bytes, rand.int_max(10), 1000 + now)
		case 8: if len(open) > 0 do filter_moved(b.filter, rand.choice(open[:]), u64(rand.int_max(100_000)), u64(rand.int_max(100_000)), 1000 + now)
		case 9:
			if len(open) == 0 do continue
			at := rand.int_max(len(open))
			filter_closed(b.filter, open[at], 5_000, 5_000, 1000 + now)
			unordered_remove(&open, at)
		case 10: if len(open) > 0 do filter_answer(b.filter, rand.choice(open[:]), rand.float64() < 0.5, now, 1000 + now)
		case 11: if round % 7 == 0 do bench_use(b, rand.choice_enum(Firewall_Mode), {blocks(site = "tracker.example"), blocks(path = "/b", address = "93.184.1.0/24")}, at = now)
		}
		filter_wake(b.filter, now, 1000 + now)
		testing.expect(t, b.filter.next_due == 0 || b.filter.next_due > now)
		for event in b.events {
			#partial switch e in event {
			case ^Flow: starts[e.id] += 1; if e.state == .Blocked do ends[e.id] += 1
			case Flow_Closed: ends[e.id] += 1
			case Flow_Blocked: ends[e.id] += 1
			case: testing.expect(t, event_flow(event) in starts && event_flow(event) not_in ends, "said something about one that isn’t open")
			}
		}
		bench_clear(b)
		if round % 50 == 0 do free_all(context.temp_allocator)
		if round % 50 == 0 do good = records(hello_bytes("tracker.example", 700))
	}
	filter_stop(b.filter, 5_000)
	for event in b.events do #partial switch e in event {
	case ^Flow: starts[e.id] += 1
	case Flow_Closed: ends[e.id] += 1
	}
	testing.expect_value(t, len(starts), len(ends))
	for id, n in starts do testing.expect(t, n == 1 && ends[id] == 1)
	testing.expect(t, b.filter.open == 0 && len(b.filter.tracked) == 0 && len(b.filter.waiting) == 0)
}

@(test)
a_full_table_drops_what_was_used_longest_ago :: proc(t: ^testing.T) {
	r := Recent(int, string){limit = 8, drops = proc(_: int, v: string) { delete(v) }}
	defer recent_free(&r)
	for i in 0 ..< 8 do recent_add(&r, i, fmt.aprint(i))
	testing.expect(t, recent_get(&r, 0)^ == "0")
	recent_add(&r, 8, fmt.aprint(8))
	testing.expect(t, recent_get(&r, 0) != nil && recent_get(&r, 1) == nil && recent_get(&r, 8) != nil && len(r.entries) == 6)
}
