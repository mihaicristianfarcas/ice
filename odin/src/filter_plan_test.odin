package ice

import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:testing"

@(private = "file")
PATHS := [?]string{`C:\Apps\one.exe`, `C:\Apps\two.exe`, `C:\Apps\three.exe`}
@(private = "file")
HOSTS := [?]string{"example.com", "www.example.com", "example.org", "api.mixpanel.com", "own.example.net", "quiet.test"}
@(private = "file")
SITES := [?]string{"example.com", "*.example.com", "example.org", "quiet.test", "nothing.test"}
@(private = "file")
PLACES := [?]string{"198.51.100.7", "198.51.100.8", "203.0.113.9", "192.168.1.4", "10.1.2.3", "100.64.0.9", "127.0.0.1", "224.0.0.251", "255.255.255.255", "0.0.0.0", "2001:db8::7", "2001:db8:1::8", "fe80::1", "fd00::5", "ff02::fb", "::1"}
@(private = "file")
NETWORKS := [?]string{"198.51.100.0/24", "198.51.100.7", "0.0.0.0/0", "::/0", "2001:db8::/48", "192.168.0.0/16", "2001:db8::7", "nonsense", "198.51.100.0/33"}
@(private = "file")
PORTS := [?]u16{53, 80, 443, 8443}

@(private = "file")
random_rule :: proc(id: u64) -> (r: Rule) {
	r = {id = id, is_on = rand.float32() < 0.9, name = fmt.tprintf("Rule %d", id), action = rand.choice_enum(Rule_Action), direction = rand.choice_enum(Rule_Direction)}
	if rand.float32() < 0.4 do r.path = rand.choice(PATHS[:])
	if rand.float32() < 0.3 do r.signer = {kind = rand.choice_enum(Signer_Match_Kind), team = "Example Ltd"}
	if rand.float32() < 0.4 do r.site = rand.choice(SITES[:])
	if rand.float32() < 0.3 do r.address = rand.choice(NETWORKS[:])
	if rand.float32() < 0.3 do r.port = rand.choice(PORTS[:])
	if rand.float32() < 0.2 do r.expires_at = rand.float32() < 0.5 ? 900 : 1_100
	if rand.float32() < 0.05 do r.bundle_id = "com.example.app"
	return
}

@(test)
what_a_system_checks_by_itself_is_what_the_rules_say :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 61)
	NOW :: Moment(1_000)
	blocked, asked, differ := 0, 0, 0
	for _ in 0 ..< 3_000 {
		defer free_all(context.temp_allocator)
		rules := make([]Rule, rand.int_max(6), context.temp_allocator)
		for &r, i in rules do r = random_rule(u64(i + 1))
		policy := Firewall_Policy{mode = rand.choice_enum(Firewall_Mode), rules = rules, own_sites = {"own.example.net"}}
		for &action in policy.lists do action = rand.choice_enum(List_Action)
		programs := make([]Program, len(PATHS), context.temp_allocator)
		for &p, i in programs do p = {path = PATHS[i], signer = {kind = rand.choice_enum(Signer_Kind), team = rand.float32() < 0.5 ? "Example Ltd" : "Other Ltd"}}
		names := make([dynamic]Plan_Name, context.temp_allocator)
		for path in PATHS do for place in PLACES do if rand.float32() < 0.4 {
			a, _ := address_parse(place)
			append(&names, Plan_Name{path, rand.choice(HOSTS[:]), a, NOW - 10})
		}
		plan := plan_make({policy = &policy, names = names[:], programs = programs, asks = true, now = NOW})
		for _ in 0 ..< 40 {
			program := &programs[rand.int_max(len(programs))]
			a, _ := address_parse(rand.choice(PLACES[:]))
			o := Opening{program = program, remote = a, port = rand.choice(PORTS[:]), transport = rand.choice_enum(Transport), is_inbound = rand.float32() < 0.3}
			if !o.is_inbound do for n in names do if n.path == program.path && n.address == a do o.host = n.host
			want, _ := policy_decide(&policy, o, NOW)
			got := plan_decide(plan.filters[:], program.path, a, o.port, o.transport, o.is_inbound)
			is_same := want.is_drop == (got != nil && got.is_block && got.kind != .Ask)
			if is_same && want.is_drop do is_same = got.name == want.rule_name && got.rule == want.rule && (got.kind == .List) == want.has_list
			if policy_asks(&policy, o, want) != (got != nil && got.kind == .Ask) do is_same = false
			if want.is_drop do blocked += 1
			if got != nil && got.kind == .Ask do asked += 1
			if is_same do continue
			differ += 1
			if differ < 4 do testing.expectf(t, false, "%v\n%v\nrules: %v\nplan: %v", o, program^, want, got == nil ? Plan_Filter{} : got^)
		}
	}
	testing.expect_value(t, differ, 0)
	testing.expect(t, blocked > 10_000 && asked > 1_000)
}

@(private = "file")
at :: proc(text: string) -> Address { a, _ := address_parse(text); return a }

@(test)
a_blocked_site_is_blocked_for_who_looked_it_up_and_not_for_long :: proc(t: ^testing.T) {
	policy := Firewall_Policy{mode = .Rules, rules = {{id = 1, is_on = true, name = "No example", action = .Block, site = "example.com"}}}
	names := []Plan_Name{{PATHS[0], "www.example.com", at("198.51.100.7"), 1_000}, {PATHS[1], "example.org", at("198.51.100.7"), 1_000}}
	is_held :: proc(plan: Plan, path: string, transport := Transport.TCP, is_open := false) -> bool {
		f := plan_decide(plan.filters[:], path, at("198.51.100.7"), 443, transport, false, is_open)
		return f != nil && f.is_block
	}
	plan := plan_make({policy = &policy, names = names, now = 1_001})
	testing.expect(t, is_held(plan, PATHS[0]) && !is_held(plan, PATHS[1]) && !is_held(plan, PATHS[2]))
	// An open connection to that address may be somebody else's. Whoever knows its name cuts it.
	testing.expect(t, !is_held(plan, PATHS[0], is_open = true) && is_held(plan, PATHS[0], .UDP, true))
	testing.expect_value(t, plan.until, 1_000 + PLAN_BLOCK_HOLDS)
	testing.expect(t, !is_held(plan_make({policy = &policy, names = names, now = plan.until}), PATHS[0]))
}

@(test)
a_yes_holds_for_the_whole_site_and_its_port_until_it_is_over :: proc(t: ^testing.T) {
	policy := Firewall_Policy{mode = .Ask}
	names := []Plan_Name{{PATHS[0], "example.org", at("198.51.100.7"), 1_000}, {PATHS[0], "example.org", at("2001:db8::7"), 1_000}}
	lets := []Plan_Let{{PATHS[0], "example.org", at("198.51.100.7"), 443, 1_300}}
	asks :: proc(plan: Plan, path, place: string, port: u16 = 443, is_open := false) -> bool {
		f := plan_decide(plan.filters[:], path, at(place), port, .TCP, false, is_open)
		return f != nil && f.kind == .Ask
	}
	plan := plan_make({policy = &policy, names = names, lets = lets, asks = true, now = 1_001})
	testing.expect(t, !asks(plan, PATHS[0], "198.51.100.7") && !asks(plan, PATHS[0], "2001:db8::7"))
	testing.expect(t, asks(plan, PATHS[0], "198.51.100.7", 80) && asks(plan, PATHS[1], "198.51.100.7") && asks(plan, PATHS[0], "203.0.113.9"))
	testing.expect(t, !asks(plan, PATHS[1], "203.0.113.9", is_open = true))
	testing.expect_value(t, plan.until, 1_300)
	testing.expect(t, asks(plan_make({policy = &policy, names = names, lets = lets, asks = true, now = 1_300}), PATHS[0], "198.51.100.7"))
	// Nobody there: nothing is held up.
	testing.expect(t, !asks(plan_make({policy = &policy, names = names, now = 1_001}), PATHS[0], "203.0.113.9"))
}

@(test)
watching_needs_no_filter_and_whoever_reads_along_is_never_in_the_way_of_itself :: proc(t: ^testing.T) {
	policy := Firewall_Policy{rules = {{id = 1, is_on = true, action = .Block}}}
	testing.expect_value(t, len(plan_make({policy = &policy, asks = true}).filters), 0)
	policy.mode = .Lockdown
	plan := plan_make({policy = &policy, relays = PATHS[2]})
	testing.expect(t, !plan_decide(plan.filters[:], PATHS[2], at("198.51.100.7"), 443, .TCP, false).is_block)
	testing.expect(t, plan_decide(plan.filters[:], PATHS[2], at("198.51.100.7"), 443, .TCP, true).is_block)
	testing.expect(t, plan_decide(plan.filters[:], PATHS[1], at("198.51.100.7"), 443, .TCP, false).is_block)
}

@(test)
too_many_names_leave_out_the_oldest_and_never_the_rest_of_the_rules :: proc(t: ^testing.T) {
	policy := Firewall_Policy{mode = .Lockdown, lists = {.Trackers = .Block, .Telemetry = .Block, .Ads = .Block, .Harmful = .Block, .Own = .Block}}
	names := make([]Plan_Name, 5_000, context.temp_allocator)
	for &n, i in names do n = {PATHS[0], "api.mixpanel.com", address_v4(198, 51, u8(i / 256), u8(i % 256)), 1_000}
	plan := plan_make({policy = &policy, names = names, now = 1_001})
	testing.expect(t, plan.missing > 0 && len(plan.filters) < PLAN_SITE_FILTERS_MAX + 100)
	testing.expect_value(t, plan_decide(plan.filters[:], PATHS[0], names[0].address, 443, .TCP, false).kind, Plan_Kind.List)
	testing.expect_value(t, plan_decide(plan.filters[:], PATHS[0], slice.last(names).address, 443, .TCP, false).kind, Plan_Kind.Lockdown)
}
