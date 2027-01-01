package ice

import "core:fmt"
import "core:strings"
import "core:testing"

// A connection of a signed app to somewhere outside, to change from there.
@(private = "file")
Sample_Flow :: struct { path, host, remote: string, port: u16, out, inn: u64, signer: Signer_Kind, transport: Transport, at: Moment }

@(private = "file")
SAMPLE := Sample_Flow{"/usr/bin/tool", "example.com", "93.184.216.34", 443, 256, 512, .Developer, .TCP, 1_000}

@(private = "file")
sample :: proc(m: Sample_Flow) -> ^Flow {
	@(static) id: u64
	id += 1
	f, p := new(Flow), new(Program)
	p.path, p.name, p.file_name, p.signer.kind = strings.clone(m.path), strings.clone("tool"), strings.clone(file_name(m.path)), m.signer
	a, _ := address_parse(m.remote)
	f.id, f.program, f.started, f.last_moved, f.host, f.remote, f.remote_port, f.transport = id, p, m.at, m.at, strings.clone(m.host), a, m.port, m.transport
	f.local, f.local_port = address_v4(192, 168, 1, 4), 50_000
	f.out, f.inn = m.out, m.inn
	return f
}

@(private = "file")
flags_of :: proc(f: ^Flow, e: ^Examiner = nil, policy: ^Firewall_Policy = nil, later := Moment(60)) -> Flags {
	e := e
	own := e == nil
	if own do e = examiner_make()
	examiner_look(e, f, policy, f.started + later)
	if own do examiner_free(e)
	return f.flags
}

@(private = "file")
severity_of :: proc(f: ^Flow, flag: Flag) -> Severity { return finding_severity(f, flag) }

@(test)
strange_connections_are_pointed_out_and_the_local_network_is_left_alone :: proc(t: ^testing.T) {
	m := SAMPLE
	m.path, m.host, m.remote, m.port, m.out, m.inn, m.signer = "/tmp/sketchy", "", "198.51.100.77", 4444, 500_000, 2_000, .Nobody
	f := sample(m)
	defer flow_discard(f)
	flags := flags_of(f)
	testing.expectf(t, flags >= {.Unsigned, .Bare_Address, .Sent_More, .Unusual_Port} && (ODIN_OS == .Windows || .Odd_Place in flags), "%v", flags)
	testing.expect(t, len(f.findings) == card(f.flags))

	m = SAMPLE
	m.host, m.remote, m.port, m.signer = "", "192.168.1.1", 80, .System
	near := sample(m)
	defer flow_discard(near)
	testing.expect_value(t, flags_of(near), Flags{})
	m.remote, m.port, m.out = "100.64.0.9", 65_210, 1_500_000
	mesh := sample(m)
	defer flow_discard(mesh)
	testing.expect_value(t, flags_of(mesh), Flags{})
}

@(test)
silence_calls_and_what_ice_cant_see_are_no_reason_to_look :: proc(t: ^testing.T) {
	m := SAMPLE
	m.host, m.remote, m.port, m.transport = "", "198.51.100.20", 3478, .UDP
	stun := sample(m)
	defer flow_discard(stun)
	testing.expect_value(t, flags_of(stun), Flags{})
	m = SAMPLE
	m.host, m.out, m.inn, m.port = "", 0, 0, 4444
	silent := sample(m)
	defer flow_discard(silent)
	testing.expect_value(t, flags_of(silent), Flags{})

	m = SAMPLE
	m.host = ""
	bare := sample(m)
	defer flow_discard(bare)
	testing.expect_value(t, flags_of(bare, later = 2), Flags{}) // the name can still come
	testing.expect_value(t, flags_of(bare), Flags{.Bare_Address})
	e := examiner_make()
	defer examiner_free(e)
	e.sees_names = false
	testing.expect_value(t, flags_of(bare, e), Flags{})
	// Somebody asked for it, though nobody knows which name.
	e.sees_names = true
	m = SAMPLE
	m.host, m.port, m.remote = "", 53, "192.168.1.1"
	asked := sample(m)
	defer flow_discard(asked)
	asked.question = new_clone(Name_Question{is_response = true, answers = make([]Name_Answer, 1)})
	asked.question.answers[0] = {kind = strings.clone("A"), value = strings.clone("93.184.216.34")}
	examiner_name(e, asked, 1_000)
	testing.expect_value(t, flags_of(bare, e), Flags{})
}

@(test)
only_where_an_app_has_not_been_before_is_new :: proc(t: ^testing.T) {
	e := examiner_make()
	defer examiner_free(e)
	known, fresh := sample(SAMPLE), SAMPLE
	defer flow_discard(known)
	fresh.host = "Brandnew.example.org"
	f := sample(fresh)
	defer flow_discard(f)
	testing.expect_value(t, flags_of(f, e), Flags{}) // nothing to compare with yet
	testing.expect_value(t, examiner_learn(e, {known}), 1)
	testing.expect_value(t, examiner_learn(e, {known}), 0)
	testing.expect_value(t, flags_of(f, e), Flags{.First_Time})
	testing.expect(t, severity_of(f, .First_Time) == .Note && !is_worth_a_look(.First_Time, f))
	testing.expect_value(t, flags_of(known, e), Flags{})
	// It comes back the same from the settings.
	habits := examiner_habits(e)
	again := examiner_make()
	defer examiner_free(again)
	examiner_set_habits(again, habits)
	testing.expect_value(t, flags_of(f, again), Flags{.First_Time})
	// A lookup goes to the name server, not to the site.
	fresh.port = 53
	lookup := sample(fresh)
	defer flow_discard(lookup)
	testing.expect_value(t, flags_of(lookup, e), Flags{})
	examiner_learn(e, {f})
	testing.expect_value(t, flags_of(f, e), Flags{})
}

@(test)
a_list_a_rule_and_a_name_behind_a_name_are_told :: proc(t: ^testing.T) {
	m := SAMPLE
	m.host = "api.mixpanel.com"
	f := sample(m)
	defer flow_discard(f)
	f.state, f.blocked_by = .Blocked, strings.clone("Trackers & Analytics (mixpanel.com)")
	testing.expect_value(t, flags_of(f), Flags{.Tracker, .Rule_Matched})
	f.is_switched = true
	testing.expect_value(t, flags_of(f), Flags{.Tracker})
	policy := FIREWALL_DEFAULT
	policy.lists[.Trackers] = .Off
	testing.expect_value(t, flags_of(f, policy = &policy), Flags{})

	m.host = "metrics.shop.example"
	g := sample(m)
	defer flow_discard(g)
	g.cnames = make([]string, 2)
	g.cnames[0], g.cnames[1] = strings.clone("cdn.example.net"), strings.clone("collector.mixpanel.com")
	testing.expect_value(t, flags_of(g), Flags{.Hidden_Name})
	testing.expect(t, strings.contains(g.findings[0].detail, "collector.mixpanel.com"))
}

@(test)
lookups_past_the_system_are_told_except_from_the_system_itself :: proc(t: ^testing.T) {
	provider :: proc(t: ^testing.T, m: Sample_Flow, exchange := "", loc := #caller_location) -> string {
		f := sample(m)
		defer flow_discard(f)
		if exchange != "" do append(&f.exchanges, Exchange{method = strings.clone("POST"), path = strings.clone(exchange), is_decrypted = true})
		_ = flags_of(f)
		for x in f.findings do if x.flag == .Private_Lookups do return strings.clone(x.title, context.temp_allocator)
		return ""
	}
	m := SAMPLE
	m.host = "mozilla.cloudflare-dns.com"
	testing.expect_value(t, provider(t, m), "DoH bypass (Cloudflare Firefox DoH)")
	m.host = "abc123.dns.nextdns.io"
	testing.expect_value(t, provider(t, m), "DoH bypass (NextDNS DoH)")
	m.host, m.remote, m.port = "", "9.9.9.9", 853
	testing.expect_value(t, provider(t, m), "DoT bypass (Quad9 DoH)")
	m.transport = .UDP
	testing.expect_value(t, provider(t, m), "DoQ bypass (Quad9 DoH)")
	m = SAMPLE
	m.host, m.remote = "", "1.1.1.1"
	testing.expect_value(t, provider(t, m), "DoH bypass (Cloudflare DoH)")
	m.host = "www.example.com"
	testing.expect_value(t, provider(t, m), "")
	m.host = "private-dns.example.net"
	testing.expect_value(t, provider(t, m, "/dns-query?dns=AAA"), "DoH bypass (Cloudflare DoH)")
	m.remote = "198.51.100.77"
	testing.expect_value(t, provider(t, m, "/dns-query"), "DoH bypass (private-dns.example.net)")
	testing.expect_value(t, provider(t, m, "/dns-querying"), "")
	when ODIN_OS != .Windows {
		m.path, m.remote, m.host, m.port = ODIN_OS == .Darwin ? "/usr/sbin/mDNSResponder" : "/usr/lib/systemd/systemd-resolved", "1.1.1.1", "", 853
		testing.expect_value(t, provider(t, m), "")
	}
}

@(test)
a_file_the_reader_trusts_is_fine_until_it_changes :: proc(t: ^testing.T) {
	e := examiner_make()
	defer examiner_free(e)
	examiner_set_pins(e, {{path = "/home/you/bin/gh", sha256 = "1111222233334444"}})
	m := SAMPLE
	m.path, m.signer = "/home/you/bin/gh", .Ad_Hoc
	f := sample(m)
	defer flow_discard(f)
	testing.expect_value(t, flags_of(f, e), Flags{.Ad_Hoc}) // nobody has read the file yet
	f.program.sha256 = strings.clone("1111222233334444")
	testing.expect_value(t, flags_of(f, e), Flags{})
	delete(f.program.sha256)
	f.program.sha256 = strings.clone("ffff0000eeee1111")
	testing.expect(t, .File_Changed in flags_of(f, e) && severity_of(f, .File_Changed) == .Serious)
}

@(test)
known_tools_and_odd_certificates_are_told :: proc(t: ^testing.T) {
	look :: proc(ja4: string, c: ^Certificate_Info = nil) -> (greeting, certificate: Severity, flags: Flags, title: string) {
		m := SAMPLE
		m.at = 1_000_000
		f := sample(m)
		defer flow_discard(f)
		f.hello = new_clone(Hello{ja4 = strings.clone(ja4)})
		if c != nil do f.hello.certificate = new_clone(Certificate_Info{subject = strings.clone("example.com"), sha256 = strings.clone("abc"), not_before = c.not_before, is_self_signed = c.is_self_signed, is_expired = c.is_expired})
		_ = flags_of(f)
		if len(f.findings) > 0 do title = strings.clone(f.findings[len(f.findings) - 1].title, context.temp_allocator)
		return severity_of(f, .Odd_Greeting), severity_of(f, .Odd_Certificate), f.flags, title
	}
	greeting, _, flags, title := look("t12d190800_d83cc789557e_16bbda4055b2")
	testing.expect(t, greeting == .Serious && title == "Suspicious TLS fingerprint: Cobalt Strike Beacon")
	greeting, _, flags, title = look("t12i030200_111111111111_222222222222")
	testing.expect(t, greeting == .Warning && flags == {.Odd_Greeting})
	greeting, _, flags, title = look("t10d120800_aaaaaaaaaaaa_bbbbbbbbbbbb")
	testing.expect(t, greeting == .Warning && title == "Suspicious TLS fingerprint: Deprecated TLS 1.0 Stack")
	for fine in ([?]string{"t13d2013h2_a09f3c656075_e0fce182f1ce", "", "_", "t12", "t12i0302_1", "tttttttttttttttt", "__________"}) {
		_, _, flags, _ = look(fine)
		testing.expectf(t, flags == {}, "%q", fine)
	}
	certificate: Severity
	_, certificate, flags, title = look("", &{is_self_signed = true, is_expired = true})
	testing.expect(t, certificate == .Serious && title == "Self-signed upstream certificate")
	_, certificate, flags, title = look("", &{is_expired = true})
	testing.expect(t, certificate == .Serious && title == "Expired upstream certificate")
	_, certificate, flags, title = look("", &{not_before = 1_000_000 - 86_400})
	testing.expect(t, certificate == .Note && title == "Newly issued TLS certificate (1d old)")
	_, _, flags, _ = look("", &{not_before = 1_000_000 - 5 * 86_400})
	testing.expect_value(t, flags, Flags{})
}

@(test)
a_program_that_just_landed_is_told_and_one_that_was_just_built_is_not :: proc(t: ^testing.T) {
	m := SAMPLE
	m.path, m.signer, m.at = "/opt/stage2", .Nobody, 100_000
	f := sample(m)
	defer flow_discard(f)
	f.program.changed_at, f.program.origin = m.at - 120, strings.clone("Downloaded via Safari")
	testing.expect(t, flags_of(f) >= {.Downloaded, .Just_Made})
	testing.expect(t, severity_of(f, .Just_Made) == .Warning && severity_of(f, .Downloaded) == .Warning)
	f.program.signer.kind = .Unknown // nobody has looked yet
	testing.expect(t, .Just_Made not_in flags_of(f))
	f.program.signer.kind, f.program.changed_at = .Nobody, m.at - 700
	testing.expect(t, .Just_Made not_in flags_of(f))
	m.path, m.signer = "/home/dev/project/.build/release/ice-cli", .Developer
	built := sample(m)
	defer flow_discard(built)
	built.program.changed_at = m.at - 30
	testing.expect_value(t, flags_of(built), Flags{})
}

@(test)
what_was_put_into_a_running_program_is_told :: proc(t: ^testing.T) {
	f := sample(SAMPLE)
	defer flow_discard(f)
	p := f.program
	p.is_changed, p.is_debugged = .No, .No
	testing.expect_value(t, flags_of(f), Flags{})
	p.is_debugged = .Yes
	testing.expect(t, .Injected in flags_of(f) && severity_of(f, .Injected) == .Warning)
	p.is_changed = .Yes
	testing.expect(t, .Injected in flags_of(f) && severity_of(f, .Injected) == (ODIN_OS == .Linux ? Severity.Warning : .Serious))
	p.injected = make([]string, 1)
	p.injected[0] = strings.clone("/tmp/evil_hook.dylib")
	testing.expect(t, .Injected in flags_of(f) && severity_of(f, .Injected) == .Serious)
	testing.expect(t, strings.contains(f.findings[0].detail, "/tmp/evil_hook.dylib"))
}

@(test)
going_around_a_vpn_is_told_only_to_who_asked_for_it :: proc(t: ^testing.T) {
	e := examiner_make()
	defer examiner_free(e)
	ways_refresh(&e.ways, 0)
	for way in e.ways.list do delete(way.name)
	clear(&e.ways.list)
	append(&e.ways.list, Way{address_v4(10, 8, 0, 2), strings.clone("utun4"), true})
	f := sample(SAMPLE)
	defer flow_discard(f)
	f.network = strings.clone("en0")
	testing.expect_value(t, flags_of(f, e), Flags{})
	e.tells_about_vpn = true
	testing.expect_value(t, flags_of(f, e), Flags{.Around_VPN})
	// Once it is over, the VPN of that time counts and not the one of now.
	f.state = .Closed
	e.ways.list[0].is_vpn = false
	testing.expect_value(t, flags_of(f, e), Flags{.Around_VPN})
	f.state = .Active
	testing.expect_value(t, flags_of(f, e), Flags{})
	e.ways.list[0].is_vpn, f.is_vpn = true, true
	testing.expect_value(t, flags_of(f, e), Flags{})
	m := SAMPLE
	m.path = "/usr/bin/tailscaled"
	tunnel := sample(m)
	defer flow_discard(tunnel)
	tunnel.network = strings.clone("en0")
	testing.expect_value(t, flags_of(tunnel, e), Flags{})
	testing.expect(t, is_tunnel_name("utun4") && !is_tunnel_name("en0"))
}

@(test)
a_schedule_is_found_among_many_places_and_with_neighbours_taking_turns :: proc(t: ^testing.T) {
	e := examiner_make()
	defer examiner_free(e)
	call :: proc(e: ^Examiner, path, host, remote: string, at: Moment) -> bool {
		m := SAMPLE
		m.path, m.host, m.remote, m.at = path, host, remote, at
		f := sample(m)
		defer flow_discard(f)
		examiner_meet(e, f)
		return .On_Schedule in f.flags
	}
	found := false
	for hour in 0 ..< 8 {
		start := f64(hour) * 3_600
		found = call(e, "/agent", "c2.example", "198.51.100.1", start)
		for other in 0 ..< 900 do call(e, "/browser", fmt.tprintf("%d-%d.example", hour, other), "198.51.100.2", start + f64(other))
	}
	testing.expect(t, found)
	for i in 0 ..< 5 do found = call(e, "/gh", "", i % 2 == 0 ? "140.82.121.5" : "140.82.121.6", 50_000 + f64(i) * 180)
	testing.expect(t, found)
	for i in 0 ..< 8 do found = call(e, "/lan", "", "192.168.1.9", 60_000 + f64(i) * 60)
	testing.expect(t, !found)
}

@(test)
only_a_real_schedule_is_one :: proc(t: ^testing.T) {
	s, ok := schedule_of({0, 30, 60.5, 90.1, 120.4, 150})
	testing.expect(t, ok && s.every > 29 && s.every < 31 && s.jitter < 0.05)
	_, ok = schedule_of({0, 7, 55, 62, 240, 250})
	testing.expect(t, !ok)
	s, ok = schedule_of({0, 3_601, 7_202, 10_801, 14_401})
	testing.expect(t, ok && s.every > 3_595 && s.every < 3_605)
	// Busy, with a pause now and then. Only the pauses look regular.
	busy: [24]Moment
	clock, steps := 0.0, [3]f64{1.4, 2.9, 3.8}
	for &b, i in busy {
		clock += i % 4 == 3 ? 6.1 : steps[i % 3]
		b = clock
	}
	_, ok = schedule_of(busy[:])
	testing.expect(t, !ok)
	pairs: [16]Moment
	for &p, i in pairs do p = f64(i / 2) * 60 + f64(i % 2) * 2
	s, ok = schedule_of(pairs[:])
	testing.expect(t, ok && abs(s.every - 60) < 0.5)
}

@(test)
what_was_seen_once_stays_when_the_contents_are_gone :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	m := SAMPLE
	m.port = 80
	f := sample(m)
	store_apply(s, f)
	x := Exchange{id = 1, method = strings.clone("GET"), path = strings.clone("/"), request_headers = make([]Header, 1)}
	x.request_headers[0] = {strings.clone("Authorization"), strings.clone("Basic dXNlcjpwYXNz")}
	store_apply(s, Flow_Read{f.id, x})
	testing.expect_value(t, f.flags, Flags{.Not_Encrypted, .Secret_Sent})
	for &old in f.exchanges do wire_free(&old)
	clear(&f.exchanges)
	f.is_abridged, f.greeting = true, true
	store_judge_all(s, 2_000)
	testing.expect_value(t, f.flags, Flags{.Not_Encrypted, .Secret_Sent})
	testing.expect(t, len(f.findings) == 2)
	// Most looks find nothing new, and then nothing is made anew.
	before := raw_data(f.findings[0].title)
	store_judge(s, f, 2_001)
	testing.expect(t, raw_data(f.findings[0].title) == before)
}

@(test)
an_upload_is_noticed_when_it_becomes_one :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	m := SAMPLE
	m.out, m.inn = 0, 0
	f := sample(m)
	store_apply(s, f)
	store_apply(s, Flow_Moved{f.id, 1_001, 90_000, 10})
	testing.expect_value(t, f.flags, Flags{})
	store_apply(s, Flow_Moved{f.id, 1_002, 20_000, 0})
	testing.expect_value(t, f.flags, Flags{.Sent_More})
	store_apply(s, Flow_Moved{f.id, 1_003, 0, 1_000_000})
	testing.expect_value(t, f.flags, Flags{})
}
