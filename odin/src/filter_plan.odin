package ice

import "core:slice"
import "core:strings"

// What the rules say, as a list of filters that a system can check by itself while a connection opens.
//
// Windows only lets a driver hold a connection until somebody has made up their mind. Everything else hands over its
// decisions beforehand: these programs, these addresses, these ports, yes or no, and the first one that fits counts. So this
// says beforehand what `policy_decide` would say to each connection, and the tests hold the two against each other.
//
// Such a filter knows addresses and no names. A rule for a site therefore becomes one filter for each address that the name
// led to, and only for the program that asked for that name, because many sites share an address.

PLAN_SITE_FILTERS_MAX :: 4_000 // for names, the latest first. A computer has a few hundred
PLAN_BLOCK_HOLDS :: 300 // seconds after a lookup. Long enough for the next tries, and an address is soon somebody else’s
PLAN_ALLOW_HOLDS :: 3_600 // the same for a yes, which harms nobody when it is late to go

Plan_Kind :: enum u8 { Rule, List, Answer, Nearby, Lockdown, Ask }

Plan_Filter :: struct {
	step:       int, // the lowest one that fits decides
	is_block:   bool,
	is_inbound: bool,
	is_v6:      bool, // each filter is for one of the two
	path:       string, // "" for every program
	network:    Network, // bits 0: everywhere
	port:       u16, // the other side's, 0 for every one
	transports: bit_set[Transport; u8],
	// Leaves alone what is open already. Windows asks its filters about everything again when one of them changes, and an
	// open connection may have been reached by another name, or allowed by an answer.
	only_new:   bool,
	kind:       Plan_Kind,
	rule:       u64,
	name:       string, // of the rule or the list, for the reader
	local_port: u16, // of the one connection that has to end, 0 for every one
}

// A name that a program looked up itself, and where that led.
Plan_Name :: struct {
	path, host: string,
	address:    Address,
	at:         Moment,
}

// What the reader said yes to, or what nobody answered in time.
Plan_Let :: struct {
	path, host: string, // host "": only the address is known
	address:    Address,
	port:       u16,
	until:      Moment,
}

Plan_Input :: struct {
	policy:   ^Firewall_Policy,
	names:    []Plan_Name, // one for each program and address, the latest first
	programs: []Program, // whose signer is known, for the rules that turn on one
	lets:     []Plan_Let,
	asks:     bool, // somebody is there to answer
	relays:   string, // the program that reads along for others, "" for none. It has asked the rules for each of them already
	now:      Moment,
}

Plan :: struct {
	filters: [dynamic]Plan_Filter,
	until:   Moment, // when it has to be made again though nothing happened, 0: never
	missing: int, // names that found no room
}

@(private = "file")
STEP_LISTS :: 1_000_000
@(private = "file")
BOTH :: bit_set[Transport; u8]{.TCP, .UDP}

// Everything that `address_is_outside` says no to.
@(private = "file")
NEARBY := [?]string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3",
	"::/127", "fc00::/7", "fe80::/10", "ff00::/8",
}

// In the temp allocator. Its texts are the input's.
plan_make :: proc(in_: Plan_Input) -> (plan: Plan) {
	plan.filters.allocator = context.temp_allocator
	policy := in_.policy
	if policy.mode == .Watch do return
	for network in ([?]string{"127.0.0.0/8", "::1/128"}) {
		n, _ := network_parse(network)
		plan_both_ways(&plan, {kind = .Nearby, network = n, is_v6 = n.address.is_v6, transports = BOTH})
	}
	if in_.relays != "" do for is_v6 in ([?]bool{false, true}) do append(&plan.filters, Plan_Filter{step = 1, kind = .Nearby, path = in_.relays, is_v6 = is_v6, transports = {.TCP}})
	for &rule, i in policy.rules {
		if !rule.is_on || rule_is_over(&rule, in_.now) do continue
		plan_until(&plan, rule.expires_at)
		plan_rule(&plan, in_, &rule, 2 + min(i, STEP_LISTS - 3))
	}
	for n in in_.names {
		list, site, is_listed := list_match(n.host, policy.own_sites)
		if !is_listed || policy.lists[list] == .Off do continue
		name := strings.concatenate({LIST_NAMES[list], " (", site, ")"}, context.temp_allocator)
		plan_site(&plan, n, {step = STEP_LISTS, kind = .List, is_block = policy.lists[list] == .Block, transports = BOTH, name = name}, in_.now)
	}
	if policy.mode == .Rules || policy.mode == .Ask && !in_.asks do return
	if policy.mode == .Ask do for let in in_.lets {
		if let.until <= in_.now do continue
		plan_until(&plan, let.until)
		f := Plan_Filter{step = STEP_LISTS + 1, kind = .Answer, path = let.path, port = let.port, transports = {.TCP}}
		plan_at(&plan, f, let.address)
		// A site often has several addresses, and the next try may go to another one.
		if let.host != "" do for n in in_.names do if n.path == let.path && n.host == let.host && n.address != let.address do plan_at(&plan, f, n.address)
	}
	for network in NEARBY {
		n, _ := network_parse(network)
		plan_both_ways(&plan, {step = STEP_LISTS + 2, kind = .Nearby, network = n, is_v6 = n.address.is_v6, transports = BOTH})
	}
	for is_v6 in ([?]bool{false, true}) {
		last := Plan_Filter{step = STEP_LISTS + 3, is_block = true, is_v6 = is_v6, transports = {.TCP}, only_new = true}
		if policy.mode == .Ask {
			last.kind = .Ask
			append(&plan.filters, last)
			continue
		}
		last.kind, last.name = .Lockdown, LOCKDOWN_NAME
		plan_both_ways(&plan, last)
		last.transports, last.only_new = {.UDP}, false
		plan_both_ways(&plan, last)
	}
	return
}

@(private = "file")
plan_until :: proc(plan: ^Plan, at: Moment) { if at > 0 && (plan.until == 0 || at < plan.until) do plan.until = at }

@(private = "file")
plan_both_ways :: proc(plan: ^Plan, f: Plan_Filter) {
	f := f
	for is_inbound in ([?]bool{false, true}) { f.is_inbound = is_inbound; append(&plan.filters, f) }
}

@(private = "file")
plan_at :: proc(plan: ^Plan, f: Plan_Filter, a: Address) {
	f := f
	f.network, f.is_v6 = {a, a.is_v6 ? 128 : 32}, a.is_v6
	append(&plan.filters, f)
}

@(private = "file")
plan_rule :: proc(plan: ^Plan, in_: Plan_Input, rule: ^Rule, step: int) {
	network: Network
	if rule.address != "" {
		ok: bool
		network, ok = network_parse(rule.address)
		if !ok do return
	}
	base := Plan_Filter{step = step, kind = .Rule, is_block = rule.action == .Block, port = rule.port, network = network, transports = BOTH, rule = rule.id, name = rule.name}
	// Which programs it is about. Who signed one is nothing a filter can see, so that is looked up for each beforehand.
	about := rule^
	about.site, about.address, about.port, about.direction = "", "", 0, .Any
	paths := make([dynamic]string, context.temp_allocator)
	if rule.bundle_id == "" && rule.signer.kind == .None do append(&paths, rule.path)
	else do for &p in in_.programs {
		if p.path != "" && rule_fits(about, {program = &p}) && !slice.contains(paths[:], p.path) do append(&paths, p.path)
	}
	if len(paths) == 0 do return
	if rule.site != "" {
		if rule.direction == .In do return
		for n in in_.names {
			if !is_site_like(n.host, rule.site) || rule.address != "" && !is_in_network(n.address, network) do continue
			if paths[0] != "" && !plan_has_path(paths[:], n.path) do continue
			plan_site(plan, n, base, in_.now)
		}
		return
	}
	for path in paths do for is_inbound in ([?]bool{false, true}) {
		if rule.direction == .Out && is_inbound || rule.direction == .In && !is_inbound do continue
		f := base
		f.path, f.is_inbound = path, is_inbound
		for is_v6 in ([?]bool{false, true}) {
			if rule.address != "" && network.address.is_v6 != is_v6 do continue
			f.is_v6 = is_v6
			append(&plan.filters, f)
		}
	}
}

@(private = "file")
plan_has_path :: proc(paths: []string, path: string) -> bool {
	for p in paths do if plan_is_path(p, path) do return true
	return false
}

// The way the rules compare them.
plan_is_path :: proc(a, b: string) -> bool {
	when ODIN_OS == .Windows do return strings.equal_fold(a, b)
	else do return a == b
}

@(private = "file")
plan_site :: proc(plan: ^Plan, n: Plan_Name, base: Plan_Filter, now: Moment) {
	f := base
	over := n.at + (f.is_block ? PLAN_BLOCK_HOLDS : PLAN_ALLOW_HOLDS)
	if over <= now do return
	if len(plan.filters) >= PLAN_SITE_FILTERS_MAX { plan.missing += 1; return }
	plan_until(plan, over)
	f.path = n.path
	if !f.is_block { plan_at(plan, f, n.address); return }
	f.transports, f.only_new = {.TCP}, true
	plan_at(plan, f, n.address)
	f.transports, f.only_new = {.UDP}, false
	plan_at(plan, f, n.address)
}

// What the system says to a connection with these filters. nil: nothing stands in its way.
plan_decide :: proc(filters: []Plan_Filter, path: string, remote: Address, port: u16, transport: Transport, is_inbound: bool, is_open := false) -> (decides: ^Plan_Filter) {
	for &f in filters {
		if f.is_inbound != is_inbound || f.is_v6 != remote.is_v6 || transport not_in f.transports || f.only_new && is_open do continue
		if f.port != 0 && f.port != port || f.network.bits > 0 && !is_in_network(remote, f.network) do continue
		if f.path != "" && !plan_is_path(f.path, path) do continue
		if decides == nil || f.step < decides.step do decides = &f
	}
	return
}

// Whether it matters to the rules that this name was looked up. Most don't, and then nothing has to be made again.
plan_wants_name :: proc(policy: ^Firewall_Policy, lets: []Plan_Let, host: string) -> bool {
	if policy.mode == .Watch do return false
	for rule in policy.rules do if rule.is_on && rule.site != "" && is_site_like(host, rule.site) do return true
	for let in lets do if let.host == host do return true
	list, _, is_listed := list_match(host, policy.own_sites)
	return is_listed && policy.lists[list] != .Off
}
