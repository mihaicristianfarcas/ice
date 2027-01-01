package ice

import "core:strings"
import "core:testing"

@(private = "file")
Told_Flow :: struct { path, host: string, remote: string, findings: []Finding }

@(private = "file")
told :: proc(id: u64, m: Told_Flow) -> ^Flow {
	f, p := new(Flow), new(Program)
	p.path, p.name, p.file_name = strings.clone(m.path), strings.clone("Birch"), strings.clone(file_name(m.path))
	a, _ := address_parse(m.remote == "" ? "203.0.113.9" : m.remote)
	f.id, f.program, f.started, f.last_moved, f.host, f.remote, f.remote_port, f.out, f.inn = id, p, 1_000, 1_000, strings.clone(m.host), a, 443, 5, 6
	for x in m.findings {
		append(&f.findings, Finding{x.flag, x.severity, strings.clone(x.title), strings.clone(x.detail)})
		f.flags += {x.flag}
	}
	return f
}

@(private = "file")
stop_of :: proc(s: Story, kind: Stop_Kind) -> Stop {
	for stop in s.stops do if stop.kind == kind do return stop
	return {}
}

@(private = "file")
fact_of :: proc(facts: []Fact, label: string) -> string {
	for f in facts do if f.label == label do return f.value
	return ""
}

@(test)
a_warning_is_told_plainly_with_the_exact_finding_behind_more :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	DETAIL :: "Oversized high-entropy DNS query (99 chars, H=4.06 bits/char)."
	f := told(1, {path = "/opt/birch", host = "api.example.com", findings = {{.Lookup_Tunnel, .Serious, "Potential DNS tunneling", DETAIL}, {.Tracker, .Warning, "", "On a list."}}})
	defer flow_discard(f)
	f.lookup.asked_at, f.lookup.answered_at = 999.9, 1_000
	context.allocator = context.temp_allocator
	story := story_make(s, f, 1_060)
	looked := stop_of(story, .Looked_Up)
	testing.expect(t, looked.tone == .Danger && looked.flags == {.Lookup_Tunnel} && fact_of(looked.details, "What Ice saw") == DETAIL)
	testing.expect(t, !strings.contains(words_explanation(.Lookup_Tunnel, "Birch"), "H="))
	// Half of what runs talks to a tracker. That is told, and nothing to be called for.
	connected := stop_of(story, .Connected)
	testing.expect(t, connected.tone == .Plain && connected.flags == {.Tracker})
}

@(test)
every_warning_has_words_and_a_place :: proc(t: ^testing.T) {
	for flag in Flag {
		reason, sentence := words_reason(flag), words_explanation(flag, "Birch")
		testing.expectf(t, reason != "" && strings.has_suffix(sentence, "."), "%v", flag)
		testing.expectf(t, !strings.contains_any(reason, "!·→") && !strings.contains(sentence, "'"), "%v", flag)
		testing.expect(t, flag_home(flag) != .None && flag_code(flag) != "")
	}
	testing.expect(t, words_explanation(.Odd_Certificate, "", "Self-signed upstream certificate") != words_explanation(.Odd_Certificate, "", "Expired upstream certificate"))
}

@(test)
who_made_a_program_and_what_it_is_inside_is_said :: proc(t: ^testing.T) {
	s := store_make()
	defer store_free(s)
	f := told(1, {path = "/opt/birch", host = "metrics.shop.example"})
	defer flow_discard(f)
	p := f.program
	p.signer, p.sha256, p.starts_by = {.Developer, strings.clone("ABC123"), strings.clone("org.example.birch"), {}}, strings.clone("aa11"), strings.clone("LaunchAgent: org.example.birch.plist")
	p.is_debugged = .Yes
	f.network, f.is_vpn = strings.clone("utun4"), true
	f.cnames = make([]string, 2)
	f.cnames[0], f.cnames[1] = strings.clone("a.example.net"), strings.clone("collector.mixpanel.com")
	f.hello, f.greeting = new_clone(Hello{version = strings.clone("TLS 1.3"), ja4 = strings.clone("t12d190800_d83cc789557e_16bbda4055b2")}), true
	context.allocator = context.temp_allocator
	story := story_make(s, f, 1_060)
	started, looked, connected, secured := stop_of(story, .Started), stop_of(story, .Looked_Up), stop_of(story, .Connected), stop_of(story, .Secured)
	testing.expect(t, strings.contains(fact_of(started.facts, "Made by"), "ABC123") || ODIN_OS == .Linux)
	testing.expect_value(t, fact_of(started.facts, "Starts by itself"), "LaunchAgent: org.example.birch.plist")
	testing.expect_value(t, fact_of(started.facts, "While running"), "A debugger is attached")
	testing.expect_value(t, fact_of(started.details, "SHA-256"), "aa11")
	testing.expect_value(t, looked.headline, "metrics.shop.example goes by another name")
	testing.expect_value(t, fact_of(looked.facts, "Really goes to"), "a.example.net, then collector.mixpanel.com")
	testing.expect_value(t, fact_of(connected.facts, "Through"), "Your VPN (utun4)")
	testing.expect_value(t, secured.headline, "Encrypted with TLS 1.3")
	testing.expect_value(t, fact_of(secured.facts, "Connects like"), "Cobalt Strike Beacon")
}

@(test)
only_what_deserves_it_calls_for_attention :: proc(t: ^testing.T) {
	is :: proc(flag: Flag, severity: Severity) -> bool {
		f := told(1, {path = "/opt/birch", host = "example.com", findings = {{flag, severity, "", ""}}})
		defer flow_discard(f)
		return is_worth_a_look(flag, f)
	}
	for flag in ([?]Flag{.Downloaded, .Ad_Hoc, .Tracker, .Unusual_Port, .Bare_Address, .First_Time, .Not_Encrypted, .Rule_Matched, .Sent_More}) {
		testing.expectf(t, !is(flag, .Warning) && is(flag, .Serious), "%v", flag)
	}
	for flag in ([?]Flag{.Unsigned, .Harmful, .Secret_Sent, .Lookup_Tunnel, .Odd_Certificate, .Around_VPN, .Injected, .On_Schedule}) {
		testing.expectf(t, is(flag, .Warning) && !is(flag, .Note), "%v", flag)
	}
	// Parts of macOS call Apple like clockwork. The address decides, not the name.
	f := told(1, {path = "/usr/libexec/tool", host = "x.apple.com", remote = "17.253.144.10", findings = {{.On_Schedule, .Warning, "", ""}}})
	defer flow_discard(f)
	f.program.is_system, f.owner = true, owner_of(f.remote)
	testing.expect(t, f.owner.asn == ASN_APPLE && !is_worth_a_look(.On_Schedule, f))
	f.remote = address_v4(203, 0, 113, 9)
	f.owner = owner_of(f.remote)
	testing.expect_value(t, is_worth_a_look(.On_Schedule, f), ODIN_OS == .Darwin)
}

@(test)
whoever_looks_names_up_for_everyone_is_not_to_blame :: proc(t: ^testing.T) {
	finding := []Finding{{.Lookup_Tunnel, .Warning, "", ""}}
	asked := told(1, {path = "/usr/sbin/mDNSResponder", findings = finding})
	defer flow_discard(asked)
	asked.remote_port, asked.question = 53, new_clone(Name_Question{name = strings.clone("api.example.com")})
	led := told(2, {path = "/opt/birch", host = "api.example.com", findings = finding})
	defer flow_discard(led)
	both := blame_make({asked, led})
	testing.expect(t, is_to_blame(both, .Lookup_Tunnel, led) && !is_to_blame(both, .Lookup_Tunnel, asked))
	alone := blame_make({asked})
	testing.expect(t, is_to_blame(alone, .Lookup_Tunnel, asked))
}

@(test)
the_loudest_reason_is_the_one_a_row_shows :: proc(t: ^testing.T) {
	f := told(1, {path = "/opt/birch", host = "example.com", findings = {{.Odd_Place, .Warning, "", ""}, {.Secret_Sent, .Serious, "", ""}, {.Downloaded, .Serious, "", ""}, {.Ad_Hoc, .Serious, "", ""}}})
	defer flow_discard(f)
	testing.expect(t, finding_weight(f, .Secret_Sent) > finding_weight(f, .Ad_Hoc) && finding_weight(f, .Ad_Hoc) > finding_weight(f, .Downloaded))
	testing.expect(t, finding_weight(f, .Downloaded) > finding_weight(f, .Odd_Place))
}

@(test)
networks_and_programs_have_the_names_people_use :: proc(t: ^testing.T) {
	testing.expect_value(t, organization_name("EXAMPLE-AS Example Hosting GmbH"), "Example Hosting")
	testing.expect_value(t, organization_name("Example, Inc."), "Example")
	testing.expect_value(t, organization_name("AT&T Services"), "AT&T Services")
	testing.expect_value(t, app_name_tidy("io.tailscale.ipn.macsys.network"), "Tailscale")
	testing.expect_value(t, app_name_tidy("com.apple.geod"), "geod")
	for same in ([?]string{"tool", "a.b", "node.js.exe", "", "...", "com..", "com.a.", "com..x"}) do testing.expect_value(t, app_name_tidy(same), same)

	whose :: proc(address: string) -> Owner { a, _ := address_parse(address); return owner_of(a) }
	testing.expect(t, whose("17.253.144.10").organization == "Apple")
	testing.expect(t, whose("1.1.1.1").asn == 13_335 && whose("142.250.190.78").organization == "Google" && whose("140.82.121.4").organization == "GitHub")
	testing.expect(t, whose("49.12.193.137").country == "DE" && strings.contains(whose("49.12.193.137").organization, "Hetzner"))
	testing.expect(t, whose("2a01:4f8::1").asn == 24_940 && whose("2001:41d0::1").asn == 16_276 && whose("2001:41d0::1").country == "FR")
	testing.expect(t, country_name("RO") == "Romania" && owner_by_name("s3.amazonaws.com").organization == "Amazon" && owner_by_name("example.com").asn == 0)
}

@(test)
a_table_of_networks_that_is_not_whole_answers_nothing :: proc(t: ^testing.T) {
	whole := make([dynamic]u8, context.temp_allocator)
	append(&whole, "ICENETS1")
	append(&whole, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0) // how many of each
	append(&whole, 0, 0, 0, 0, 0, 0, 0, 0)
	append(&whole, 0, 0, 0, 8, 255, 255, 255, 8, 0, 0, 0, 0) // 8.0.0.0 to 8.255.255.255, owner 0
	append(&whole, 15, 0, 0, 0, 0, 0, 0, 0, 3, 0, 85, 83, 1, 0, 0, 0) // AS15, three letters, US, CDN
	append(&whole, "abc")
	inside := address_v4(8, 8, 8, 8)
	testing.expect_value(t, networks_owner(networks_open(whole[:]), inside), Owner{"abc", 15, "US"})
	testing.expect_value(t, networks_owner(networks_open(whole[:]), address_v4(9, 0, 0, 0)), Owner{})
	for length in 0 ..< len(whole) do testing.expect_value(t, networks_owner(networks_open(whole[:length]), inside), Owner{})
	for i in 40 ..< 60 {
		before := whole[i]
		whole[i] = 0xff
		_ = networks_owner(networks_open(whole[:]), inside)
		whole[i] = before
	}
}
