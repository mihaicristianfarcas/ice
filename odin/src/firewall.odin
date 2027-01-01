package ice

import "core:strconv"
import "core:strings"

// What a policy says about a connection. This runs while the connection waits, so it reads nothing, asks nobody, and only
// allocates for the length of the call.

// What a connection is like when something has to be decided about it.
Opening :: struct {
	program:    ^Program,
	host:       string, // "" when no name is known yet
	// Other names that led to the same address. They decide nothing: many sites can share an address, and a rule about one of
	// them must not hit the others. Where one of them is a tracker, the examiner says so.
	aliases:    []string,
	remote:     Address,
	port:       u16,
	transport:  Transport,
	is_inbound: bool,
}

LOCKDOWN_NAME :: "Lockdown Mode (Default Deny)"

// The rules in their order, then the lists, then the mode. What stays on this computer is never held back.
// `may_change`: once the name is known the answer could be another one, so it is worth waiting for it.
policy_decide :: proc(policy: ^Firewall_Policy, opening: Opening, now: Moment) -> (decision: Decision, may_change: bool) {
	if address_is_loopback(opening.remote) do return
	may_drop := policy.mode != .Watch
	for &rule in policy.rules {
		if !rule.is_on || rule_is_over(&rule, now) do continue
		fits, wants_name := rule_match(&rule, opening)
		if wants_name && may_drop do may_change = true
		if fits do return {action = rule.action, is_drop = rule.action == .Block && may_drop, rule = rule.id, rule_name = rule.name}, may_change
	}
	if opening.host == "" {
		// Being told about it later is early enough, unless it saves the reader a question.
		for action in policy.lists do if action == .Block && may_drop || action == .Tell && policy.mode == .Ask do may_change = true
	} else if list, site, is_listed := list_match(opening.host, policy.own_sites); is_listed && policy.lists[list] != .Off {
		is_block := policy.lists[list] == .Block
		name := strings.concatenate({LIST_NAMES[list], " (", site, ")"}, context.temp_allocator)
		return {action = is_block ? .Block : .Tell, is_drop = is_block && may_drop, rule_name = name, list = list, has_list = true}, false
	}
	if policy.mode == .Lockdown && address_is_outside(opening.remote) do return {action = .Block, is_drop = true, rule_name = LOCKDOWN_NAME}, may_change
	return
}

// What Ask means: only an outgoing connection to somewhere outside is worth a question, and only when no rule and no list has
// answered it. Everything else may depend on being quick: calls, games, the local network. Whoever asks also has to know that
// somebody is there to answer.
policy_asks :: proc(policy: ^Firewall_Policy, opening: Opening, decision: Decision) -> bool {
	return policy.mode == .Ask && decision.rule == 0 && !decision.has_list && !opening.is_inbound && opening.transport == .TCP && address_is_outside(opening.remote)
}

// Some rule for this program only counts with a signature that was checked. That is slow, so it is asked for only then.
policy_needs_signer :: proc(policy: ^Firewall_Policy, program: ^Program, now: Moment) -> bool {
	if policy.mode == .Watch || program.signer.kind != .Unknown do return false
	for &rule in policy.rules {
		if !rule.is_on || rule_is_over(&rule, now) || rule.signer.kind == .None do continue
		is_named := rule_names(&rule, program)
		if rule.action == .Allow {
			if is_named do return true
		} else if rule_names_nobody(&rule) || !is_named && rule.signer.id != "" {
			// A Block also finds its app under another name, by who signed it.
			return true
		}
	}
	return false
}

rule_is_over :: proc(rule: ^Rule, now: Moment) -> bool { return rule.expires_at > 0 && now >= rule.expires_at }

// Whether a rule is about a connection. Whether it is on, over or before others is another question.
rule_fits :: proc(rule: Rule, o: Opening) -> bool {
	rule := rule
	fits, _ := rule_match(&rule, o)
	return fits
}

@(private = "file")
rule_match :: proc(rule: ^Rule, o: Opening) -> (fits, wants_name: bool) {
	if rule.direction == .Out && o.is_inbound || rule.direction == .In && !o.is_inbound do return
	if rule.port != 0 && rule.port != o.port do return
	if rule.address != "" && !is_address_in(o.remote, rule.address) do return
	nobody: Program
	if !rule_is_about(rule, o.program != nil ? o.program : &nobody) do return
	if rule.site == "" do return true, false
	if o.host == "" do return false, true
	return is_site_like(o.host, rule.site), false
}

rule_names_nobody :: proc(rule: ^Rule) -> bool { return rule.bundle_id == "" && rule.path == "" }

// Whether a program is the one a rule names. True for a rule that names none.
@(private = "file")
rule_names :: proc(rule: ^Rule, p: ^Program) -> bool {
	if rule.bundle_id != "" && !strings.equal_fold(rule.bundle_id, p.bundle_id) do return false
	when ODIN_OS == .Windows do return rule.path == "" || strings.equal_fold(rule.path, p.path)
	else do return rule.path == "" || rule.path == p.path
}

// The two kinds of rule fail in opposite ways, so they look differently. An Allow has to be sure: the name has to fit and the
// signature as well, or anybody could claim the name. A Block has to hold: the name is enough, whoever signed it, because an
// app that was signed again, updated by a new owner or changed while it runs is still the one that was blocked, and so are the
// helpers inside it. The signature is a second way to find it, under another name.
@(private = "file")
rule_is_about :: proc(rule: ^Rule, p: ^Program) -> bool {
	is_named := rule_names(rule, p)
	if rule.signer.kind == .None do return is_named
	is_signer := signer_fits(rule.signer, p)
	if rule.action == .Allow || rule_names_nobody(rule) do return is_named && is_signer
	return is_named || is_signer && rule.signer.id != ""
}

@(private = "file")
signer_fits :: proc(want: Signer_Match, p: ^Program) -> bool {
	// Code that changed while it ran is nobody's any more.
	if p.is_changed == .Yes do return false
	switch want.kind {
	case .None: return true
	case .System: if p.signer.kind != .System do return false
	case .Team: if p.signer.kind != .Developer || want.team == "" || p.signer.team != want.team do return false
	}
	return want.id == "" || p.signer.id == want.id
}

// How a new rule finds a program again. A Block goes by the bundle ID, so that it also holds for the helpers of an app and
// after an update. An Allow does so only with a signature to check. Without one, the file is all that tells it apart.
// The texts stay the program's. A program that nobody knew leaves the rule without a name, and that is a rule about everything:
// don't keep it.
rule_concern :: proc(rule: ^Rule, p: ^Program) {
	rule.bundle_id, rule.path, rule.signer = "", "", {}
	#partial switch p.signer.kind {
	case .System: rule.signer = {kind = .System, id = p.signer.id}
	case .Developer: if p.signer.team != "" do rule.signer = {kind = .Team, team = p.signer.team, id = p.signer.id}
	}
	if p.bundle_id == "" || rule.action == .Allow && rule.signer.kind == .None { rule.path = p.path; return }
	rule.bundle_id = p.bundle_id
	// The helpers inside an app have names of their own, and its maker vouches for them. The system's maker signs too many
	// programs for that: one that sends whatever it is told would only need a folder with Safari's ID around it.
	if rule.action == .Allow && rule.signer.kind == .Team do rule.signer.id = ""
}

// "example.com" and "*.example.com" both stand for the site and everything below it.
is_site_like :: proc(site, pattern: string) -> bool {
	s, p := strings.trim_right(site, "."), strings.trim_space(pattern)
	p = strings.trim(strings.trim_prefix(p, "*."), ".")
	if p == "" || len(s) < len(p) do return false
	at := len(s) - len(p)
	return (at == 0 || s[at - 1] == '.') && strings.equal_fold(s[at:], p)
}

Network :: struct { address: Address, bits: int } // bits 0: every address of its kind

// "198.51.100.7", "198.51.100.0/24" and "2001:db8::/32".
is_address_in :: proc(a: Address, network: string) -> bool {
	n, ok := network_parse(network)
	return ok && is_in_network(a, n)
}

network_parse :: proc(network: string) -> (n: Network, ok: bool) {
	text, bits := network, ""
	slash := strings.index_byte(network, '/')
	if slash >= 0 do text, bits = network[:slash], strings.trim_space(network[slash + 1:])
	text = strings.trim_space(text)
	n.address = address_parse(text) or_return
	longest := n.address.is_v6 ? 128 : 32
	if slash < 0 { n.bits = longest; return n, true }
	prefix := strconv.parse_uint(bits, 10) or_return
	if prefix > 128 do return
	// A network such as ::ffff:10.0.0.0/104 is an IPv4 one, with a prefix counted from the start of the IPv6 address.
	n.bits = int(prefix)
	if !n.address.is_v6 && strings.index_byte(text, ':') >= 0 do n.bits -= 96
	return n, n.bits >= 0 && n.bits <= longest
}

is_in_network :: proc(a: Address, n: Network) -> bool {
	if n.address.is_v6 != a.is_v6 do return false
	for i, left := 0, n.bits; left > 0; i, left = i + 1, left - 8 {
		mask := left >= 8 ? 0xff : ~u8(0) << uint(8 - left)
		if (a.bytes[i] ~ n.address.bytes[i]) & mask != 0 do return false
	}
	return true
}
