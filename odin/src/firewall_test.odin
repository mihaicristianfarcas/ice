package ice

import "core:math/rand"
import "core:mem"
import "core:testing"

@(private = "file")
opening :: proc(p: ^Program, host: string, remote := "93.184.216.34", port := u16(443)) -> Opening {
	a, _ := address_parse(remote)
	return {program = p, host = host, remote = a, port = port}
}

@(private = "file")
decide :: proc(policy: ^Firewall_Policy, o: Opening, now: Moment = 1_000) -> Decision {
	d, _ := policy_decide(policy, o, now)
	return d
}

@(test)
the_first_rule_that_fits_decides_then_the_lists_then_the_mode :: proc(t: ^testing.T) {
	rules := []Rule{
		{id = 1, is_on = true, name = "Allow Apple", action = .Allow, site = "*.apple.com"},
		{id = 2, is_on = true, name = "Block Suspicious Subnet", action = .Block, address = "198.51.100.0/24"},
		{id = 3, is_on = true, name = "Expired", action = .Block, site = "example.org", expires_at = 940},
		{id = 4, is_on = true, name = "Block App Telemetry Port", action = .Block, direction = .Out, bundle_id = "com.noisy.App", port = 8443},
		{id = 5, name = "Off", action = .Block, site = "example.org"},
	}
	policy := Firewall_Policy{mode = .Rules, rules = rules, own_sites = {"evil-tracker.io"}, lists = {.Trackers = .Block, .Telemetry = .Tell, .Ads = .Off, .Harmful = .Block, .Own = .Block}}
	nobody, noisy: Program
	noisy.bundle_id = "COM.noisy.app" // small or large letters don't matter to macOS

	d := decide(&policy, opening(&nobody, "diagnostics.apple.com", "17.253.144.10"))
	testing.expect(t, d.action == .Allow && !d.is_drop && d.rule == 1)
	d = decide(&policy, opening(&nobody, "", "198.51.100.42"))
	testing.expect(t, d.is_drop && d.rule_name == "Block Suspicious Subnet")
	testing.expect_value(t, decide(&policy, opening(&nobody, "example.org")), Decision{})
	testing.expect(t, decide(&policy, opening(&noisy, "collect.noisy.com", "203.0.113.10", 8443)).is_drop)
	testing.expect(t, !decide(&policy, opening(&noisy, "collect.noisy.com", "203.0.113.10", 443)).is_drop)
	incoming := opening(&noisy, "", "203.0.113.10", 8443)
	incoming.is_inbound = true
	testing.expect(t, !decide(&policy, incoming).is_drop)
	d = decide(&policy, opening(&nobody, "api.mixpanel.com"))
	testing.expect(t, d.is_drop && d.has_list && d.list == .Trackers && d.rule_name == "Trackers & Analytics (mixpanel.com)")
	d = decide(&policy, opening(&nobody, "ingest.evil-tracker.io"))
	testing.expect(t, d.is_drop && d.list == .Own)

	policy.mode = .Watch
	d = decide(&policy, opening(&nobody, "api.mixpanel.com"))
	testing.expect(t, d.action == .Block && !d.is_drop)
	policy.mode = .Lockdown
	d = decide(&policy, opening(&nobody, "random.example.net"))
	testing.expect(t, d.is_drop && d.rule == 0 && d.rule_name == LOCKDOWN_NAME)
	for near in ([?]string{"192.168.1.10", "127.0.0.1", "::1", "100.64.1.1", "fe80::1", "224.0.0.251", "255.255.255.255"}) {
		testing.expectf(t, !decide(&policy, opening(&nobody, "", near)).is_drop, "%s", near)
	}
	// Nothing holds back what stays on this computer, not even a rule.
	policy.rules = {{id = 6, is_on = true, action = .Block, port = 443}}
	testing.expect_value(t, decide(&policy, opening(&nobody, "", "127.0.0.1")), Decision{})
}

@(test)
a_name_is_waited_for_only_when_it_could_change_the_answer :: proc(t: ^testing.T) {
	policy := Firewall_Policy{mode = .Rules, rules = {{id = 1, is_on = true, action = .Block, site = "evil.test", port = 443}}}
	p: Program
	waits :: proc(policy: ^Firewall_Policy, o: Opening) -> bool { _, may := policy_decide(policy, o, 1_000); return may }
	testing.expect(t, waits(&policy, opening(&p, "")))
	testing.expect(t, !waits(&policy, opening(&p, "", port = 80)))
	testing.expect(t, !waits(&policy, opening(&p, "good.test")))
	policy.rules = nil
	testing.expect(t, !waits(&policy, opening(&p, "")))
	policy.lists[.Trackers] = .Block
	testing.expect(t, waits(&policy, opening(&p, "")))
	policy.mode = .Watch
	testing.expect(t, !waits(&policy, opening(&p, "")))
}

@(test)
asking_follows_the_rules_and_only_asks_about_what_they_leave_open :: proc(t: ^testing.T) {
	policy := Firewall_Policy{mode = .Ask, rules = {{id = 1, is_on = true, action = .Block, site = "evil.test"}, {id = 2, is_on = true, action = .Allow, site = "good.test"}}}
	p: Program
	asks :: proc(policy: ^Firewall_Policy, o: Opening) -> bool { return policy_asks(policy, o, decide(policy, o)) }
	testing.expect(t, decide(&policy, opening(&p, "evil.test")).is_drop && !asks(&policy, opening(&p, "evil.test")))
	testing.expect(t, decide(&policy, opening(&p, "good.test")).rule == 2 && !asks(&policy, opening(&p, "good.test")))
	testing.expect(t, asks(&policy, opening(&p, "new.test")) && !decide(&policy, opening(&p, "new.test")).is_drop)
	testing.expect(t, !asks(&policy, opening(&p, "", "192.168.1.7")))
	quick := opening(&p, "new.test")
	quick.transport = .UDP
	testing.expect(t, !asks(&policy, quick))
	quick = opening(&p, "new.test")
	quick.is_inbound = true
	testing.expect(t, !asks(&policy, quick))
}

@(test)
an_allow_counts_only_with_a_checked_signature :: proc(t: ^testing.T) {
	safari := Rule{id = 1, is_on = true, action = .Allow, bundle_id = "com.apple.Safari", signer = {.System, "", "com.apple.Safari"}}
	vendor := Rule{id = 2, is_on = true, action = .Allow, bundle_id = "com.vendor.Client", signer = {.Team, "VENDOR123", "com.vendor.Client"}}
	policy := Firewall_Policy{mode = .Lockdown, rules = {safari, vendor}}
	is_let :: proc(policy: ^Firewall_Policy, id: string, signer: Signer, is_changed := Certainty.No) -> bool {
		p := Program{bundle_id = id, path = "/x", signer = signer, is_changed = is_changed}
		return !decide(policy, opening(&p, "example.com")).is_drop
	}
	testing.expect(t, is_let(&policy, "com.apple.Safari", {kind = .System, id = "com.apple.Safari"}))
	testing.expect(t, !is_let(&policy, "com.apple.Safari", {}))
	testing.expect(t, !is_let(&policy, "com.apple.Safari", {kind = .Nobody}))
	testing.expect(t, !is_let(&policy, "com.apple.Safari", {kind = .Ad_Hoc, id = "com.apple.Safari"}))
	testing.expect(t, !is_let(&policy, "com.apple.Safari", {kind = .Developer, team = "EVIL99999", id = "com.apple.Safari"}))
	testing.expect(t, !is_let(&policy, "com.apple.Safari", {kind = .System, id = "com.apple.Safari"}, .Yes))
	// The system's own curl in a folder that says it is Safari.
	testing.expect(t, !is_let(&policy, "com.apple.Safari", {kind = .System, id = "com.apple.curl"}))
	testing.expect(t, is_let(&policy, "com.vendor.Client", {kind = .Developer, team = "VENDOR123", id = "com.vendor.Client"}))
	testing.expect(t, !is_let(&policy, "com.vendor.Client", {kind = .Developer, team = "OTHER9999", id = "com.vendor.Client"}))

	// Reading a signature is slow, so only a rule that turns on one is worth it.
	needs :: proc(rule: Rule, p: Program, mode := Firewall_Mode.Rules) -> bool {
		p := p
		policy := Firewall_Policy{mode = mode, rules = {rule}}
		return policy_needs_signer(&policy, &p, 1_000)
	}
	testing.expect(t, needs(vendor, {bundle_id = "com.vendor.Client"}) && !needs(vendor, {bundle_id = "com.other"}))
	testing.expect(t, !needs(vendor, {bundle_id = "com.vendor.Client"}, .Watch))
	testing.expect(t, !needs(vendor, {bundle_id = "com.vendor.Client", signer = {kind = .Nobody}}))
	block := vendor
	block.action = .Block
	testing.expect(t, !needs(block, {bundle_id = "com.vendor.Client"}) && needs(block, {bundle_id = "com.other"}))
	block.signer.id = ""
	testing.expect(t, !needs(block, {bundle_id = "com.other"}))
}

@(test)
a_blocked_app_stays_blocked_whoever_signs_it_and_whatever_it_is_called :: proc(t: ^testing.T) {
	MAIN :: "/Applications/Foo.app/Contents/MacOS/Foo"
	own := Signer{kind = .Developer, team = "FOO1234567", id = "com.foo"}
	foo := Program{bundle_id = "com.foo", path = MAIN, signer = own}
	rule := Rule{id = 1, is_on = true, action = .Block}
	rule_concern(&rule, &foo)
	policy := Firewall_Policy{mode = .Rules, rules = {rule}}
	is_blocked :: proc(policy: ^Firewall_Policy, p: Program) -> bool { p := p; return decide(policy, opening(&p, "example.com")).is_drop }
	testing.expect(t, is_blocked(&policy, foo))
	testing.expect(t, is_blocked(&policy, {bundle_id = "com.foo", path = "/Applications/Foo.app/Contents/Helpers/sync", signer = {kind = .Developer, team = "FOO1234567", id = "com.foo.sync"}}))
	testing.expect(t, is_blocked(&policy, {bundle_id = "com.foo", path = MAIN, signer = {kind = .Developer, team = "BUYER12345", id = "com.foo"}}))
	testing.expect(t, is_blocked(&policy, {bundle_id = "com.foo", path = MAIN}))
	testing.expect(t, is_blocked(&policy, {bundle_id = "com.foo", path = MAIN, signer = own, is_changed = .Yes}))
	testing.expect(t, is_blocked(&policy, {bundle_id = "com.other", path = "/tmp/Other.app/Contents/MacOS/Foo", signer = own}))
	testing.expect(t, !is_blocked(&policy, {bundle_id = "com.foo.two", path = "/two", signer = {kind = .Developer, team = "FOO1234567", id = "com.foo.two"}}))
	testing.expect(t, !is_blocked(&policy, {path = "/usr/bin/curl", signer = {kind = .System, id = "com.apple.curl"}}))

	// Without a signature a Block still goes by the ID, and an Allow only by the file.
	plain := Program{bundle_id = "com.foo", path = MAIN, signer = {kind = .Ad_Hoc}}
	rule_concern(&rule, &plain)
	testing.expect(t, rule.bundle_id == "com.foo" && rule.path == "" && rule.signer.kind == .None)
	rule.action = .Allow
	rule_concern(&rule, &plain)
	testing.expect(t, rule.bundle_id == "" && rule.path == MAIN)
	// The helpers of an app are covered by its maker.
	rule_concern(&rule, &foo)
	testing.expect(t, rule.bundle_id == "com.foo" && rule.signer.team == "FOO1234567" && rule.signer.id == "")
	unknown: Program
	rule_concern(&rule, &unknown)
	testing.expect(t, rule.bundle_id == "" && rule.path == "")
}

@(test)
sites_and_networks_are_compared_whole :: proc(t: ^testing.T) {
	for pair in ([?][2]string{{"example.com", "example.com"}, {"a.example.com", "*.example.com"}, {"example.com", "*.example.com"}, {"A.Example.COM.", " example.com "}, {"a.example.com", ".example.com"}}) {
		testing.expectf(t, is_site_like(pair[0], pair[1]), "%v", pair)
	}
	for pair in ([?][2]string{{"badexample.com", "example.com"}, {"example.com", "a.example.com"}, {"example.com", ""}, {"", "example.com"}, {"example.com", "*."}, {"example.com.evil.test", "example.com"}}) {
		testing.expectf(t, !is_site_like(pair[0], pair[1]), "%v", pair)
	}
	is_in :: proc(a, network: string) -> bool { x, ok := address_parse(a); return ok && is_address_in(x, network) }
	for pair in ([?][2]string{{"198.51.100.42", "198.51.100.0/24"}, {"198.51.100.42", "198.51.100.42"}, {"1.2.3.4", "0.0.0.0/0"}, {"10.1.2.3", "10.0.0.0/9"}, {"2001:db8::7", "2001:db8::/32"}, {"::ffff:10.0.0.1", "10.0.0.0/8"}, {"10.0.0.1", "::ffff:10.0.0.0/104"}, {"2001:db8::1", "2001:DB8:0::1"}}) {
		testing.expectf(t, is_in(pair[0], pair[1]), "%v", pair)
	}
	for pair in ([?][2]string{{"198.51.101.42", "198.51.100.0/24"}, {"10.200.0.1", "10.0.0.0/9"}, {"1.2.3.4", "1.2.3.4/33"}, {"1.2.3.4", "1.2.3.4/x"}, {"1.2.3.4", "1.2.3.4/"}, {"1.2.3.4", "/0"}, {"2001:db9::1", "2001:db8::/32"}, {"1.2.3.4", "::/0"}, {"10.0.0.1", "::ffff:10.0.0.0/40"}}) {
		testing.expectf(t, !is_in(pair[0], pair[1]), "%v", pair)
	}
}

// It runs while a connection waits, and this process has every test's memory in one place: so it is counted here.
@(test)
deciding_keeps_no_memory :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	policy := Firewall_Policy{mode = .Lockdown, rules = {{id = 1, is_on = true, action = .Block, site = "*.evil.test", address = "10.0.0.0/8"}}, lists = {.Trackers = .Block, .Telemetry = .Block, .Ads = .Block, .Harmful = .Block, .Own = .Block}}
	p: Program
	for host in ([?]string{"", "a.b.c.mixpanel.com", "example.com"}) do for _ in 0 ..< 10 do testing.expect(t, decide(&policy, opening(&p, host)).is_drop)
	testing.expect(t, policy_needs_signer(&policy, &p, 1_000) == false)
}

@(test)
noise_in_a_rule_blocks_nothing_by_accident_and_never_crashes :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 11)
	a, _ := address_parse("93.184.216.34")
	for _ in 0 ..< NOISE_ROUNDS {
		_ = is_address_in(a, string(damaged(transmute([]u8)string("93.184.216.0/24"))))
		_ = is_address_in(a, string(damaged(transmute([]u8)string("::ffff:93.184.216.0/120"))))
		_ = is_site_like(string(damaged(transmute([]u8)string("a.example.com"))), string(damaged(transmute([]u8)string("*.example.com"))))
		_, _, _ = list_match(string(damaged(transmute([]u8)string("a.b.mixpanel.com"))))
		free_all(context.temp_allocator)
	}
}
