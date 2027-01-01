package ice

import "base:runtime"
import "core:fmt"
import "core:math"
import "core:slice"
import "core:strings"

// What is worth pointing out about a connection. Everything that judges one is here: its program, its name, its server, how
// much it moved, and when it comes back. The store calls it when something about a connection is new. Main thread only.

// How long Ice waits for a name before it says that there was none.
NAME_WAIT :: 5
SENT_MUCH :: 100_000

BEACONS_MAX :: 4_096
BEACON_CALLS :: 24
ANSWERED_MAX :: 4_096
HABIT_APPS_MAX :: 2_000
HABIT_PLACES_MAX :: 2_000

Beacon :: struct {
	calls: [BEACON_CALLS]Moment,
	n:     int,
}

// Where an app has been before, as far as the reader called it normal.
Habit :: struct { app: string, places: []string }

Examiner :: struct {
	allocator:       runtime.Allocator,
	sees_names:      bool, // lookups pass by here, so a missing one means something
	tells_about_vpn: bool, // from the reader's settings
	beacons:         map[string]Beacon,
	bursts:          Bursts,
	answered:        [2]map[Address]bool, // what lookups led to lately. When the first is full, the second is forgotten
	habits:          map[string]map[string]bool,
	pins:            map[string]string, // path, checksum
	ways:            Ways,
}

examiner_make :: proc() -> ^Examiner {
	e := new(Examiner)
	e.allocator, e.sees_names = context.allocator, true // until the monitor knows better
	return e
}

examiner_free :: proc(e: ^Examiner) {
	context.allocator = e.allocator
	examiner_forget(e)
	habits_clear(e)
	pins_clear(e)
	ways_free(&e.ways)
	free(e)
}

// With the record goes what was learned from it. Pins and known places are settings, so they stay.
examiner_forget :: proc(e: ^Examiner) {
	context.allocator = e.allocator
	for key in e.beacons do delete(key)
	delete(e.beacons)
	for &half in e.answered { delete(half); half = nil }
	e.beacons = nil
	bursts_free(&e.bursts)
}

// ── Settings ──

// Copies them. Judge everything again afterwards, with `store_judge_all`.
examiner_set_pins :: proc(e: ^Examiner, pins: []Pin) {
	context.allocator = e.allocator
	pins_clear(e)
	for p in pins do if p.path != "" && p.sha256 != "" && p.path not_in e.pins do e.pins[strings.clone(p.path)] = strings.clone(p.sha256)
}

@(private = "file")
pins_clear :: proc(e: ^Examiner) {
	for path, sum in e.pins { delete(path); delete(sum) }
	delete(e.pins)
	e.pins = nil
}

// "This is normal": wherever these went is known from now on. Gives back how many places are new.
examiner_learn :: proc(e: ^Examiner, flows: []^Flow) -> (fresh: int) {
	context.allocator = e.allocator
	for f in flows do if f.host != "" && !flow_is_lookup(f) && habit_add(e, app_of(f.program).id, f.host) do fresh += 1
	return
}

@(private = "file")
habit_add :: proc(e: ^Examiner, app, host: string) -> bool {
	if app not_in e.habits {
		if len(e.habits) >= HABIT_APPS_MAX do return false
		e.habits[strings.clone(app)] = {}
	}
	places := &e.habits[app]
	place := strings.to_lower(host, context.temp_allocator)
	if place in places || len(places) >= HABIT_PLACES_MAX do return false
	places[strings.clone(place)] = true
	return true
}

// To keep them. Lives until the end of the call from outside.
examiner_habits :: proc(e: ^Examiner) -> []Habit {
	list := make([dynamic]Habit, 0, len(e.habits), context.temp_allocator)
	for app, places in e.habits {
		h := Habit{app, make([]string, len(places), context.temp_allocator)}
		n := 0
		for p in places { h.places[n] = p; n += 1 }
		slice.sort(h.places)
		append(&list, h)
	}
	slice.sort_by(list[:], proc(a, b: Habit) -> bool { return a.app < b.app })
	return list[:]
}

// Instead of the ones it has. Copies them.
examiner_set_habits :: proc(e: ^Examiner, habits: []Habit) {
	context.allocator = e.allocator
	habits_clear(e)
	for h in habits do for place in h.places do habit_add(e, h.app, place)
}

@(private = "file")
habits_clear :: proc(e: ^Examiner) {
	for app, places in e.habits {
		for place in places do delete(place)
		delete(places)
		delete(app)
	}
	delete(e.habits)
	e.habits = nil
}

// ── What passes by ──

// Once for each new connection: whether it is one of many that come like clockwork.
examiner_meet :: proc(e: ^Examiner, f: ^Flow) {
	if !f.was_open && !f.is_inbound && !flow_is_lookup(f) && address_is_outside(f.remote) {
		if every, jitter, calls, ok := beacon_note(e, f); ok do finding_add(f, .On_Schedule, .Warning,
			fmt.tprintf("Periodic beaconing (~%.0fs)", every),
			fmt.tprintf("%s contacted %s %d times at regular %.1fs intervals (%.1f%% jitter).", f.program.name, flow_destination(f), calls, every, jitter * 100))
	}
	examiner_name(e, f, f.started)
}

// The name of a connection is known now, or what a lookup asked for.
examiner_name :: proc(e: ^Examiner, f: ^Flow, at: Moment) {
	context.allocator = e.allocator
	name := f.host
	if q := f.question; q != nil {
		if q.name != "" do name = q.name
		if q.is_response do for a in q.answers do if address, ok := address_parse(a.value); ok {
			if len(e.answered[0]) >= ANSWERED_MAX {
				e.answered[0], e.answered[1] = e.answered[1], e.answered[0]
				clear(&e.answered[0])
			}
			e.answered[0][address] = true
		}
	}
	if name == "" do return
	for x in f.findings do if is_burst(x) do return
	if burst, ok := bursts_note(&e.bursts, app_of(f.program).id, name, at); ok do finding_add(f, burst.flag, burst.severity, "Potential DNS tunneling", burst.detail)
}

// A request that was read along, new or answered now. Looks only at this one: a connection can have thousands.
examiner_read :: proc(e: ^Examiner, f: ^Flow, x: ^Exchange) {
	if address_is_outside(f.remote) do secrets_add(f, secrets_in_exchange(x, secrets_known(f)))
}

// For a connection whose requests nobody could take apart. True when there is something new to say.
examiner_said :: proc(e: ^Examiner, f: ^Flow, c: ^Chunk) -> bool {
	if !address_is_outside(f.remote) do return false
	found := secrets_in_chunk(c, secrets_known(f))
	secrets_add(f, found)
	return len(found) > 0
}

@(private = "file")
SECRET_TITLE :: "Sensitive data outbound: "

@(private = "file")
secrets_known :: proc(f: ^Flow) -> (known: Secret_Kinds) {
	for x in f.findings do if x.flag == .Secret_Sent {
		for name, kind in SECRET_NAMES do if strings.trim_prefix(x.title, SECRET_TITLE) == name do known += {kind}
	}
	return
}

@(private = "file")
secrets_add :: proc(f: ^Flow, found: []Secret) {
	for s in found {
		name := SECRET_NAMES[s.kind]
		finding_add(f, .Secret_Sent, .Serious, strings.concatenate({SECRET_TITLE, name}, context.temp_allocator),
			fmt.tprintf("Detected %s (%s) leaving to %s in %s.", name, s.preview, flow_destination(f), s.place))
	}
}

// ── Looking ──

// Bytes move all the time. Whether that changes anything about a connection is quick to say.
examiner_wants :: proc(e: ^Examiner, f: ^Flow, now: Moment) -> bool {
	return has_sent_more(f) != (.Sent_More in f.flags) || is_bare(e, f, now) != (.Bare_Address in f.flags)
}

@(private = "file")
has_sent_more :: proc(f: ^Flow) -> bool {
	return f.out >= SENT_MUCH && f64(f.out) >= 5 * f64(max(f.inn, 1)) && address_is_outside(f.remote)
}

// Programs that look nothing up. Whoever was there before Ice looked could have done so earlier.
@(private = "file")
is_bare :: proc(e: ^Examiner, f: ^Flow, now: Moment) -> bool {
	if !e.sees_names || f.host != "" || f.is_inbound || f.was_open || f.program.is_system || !has_happened(f) do return false
	switch f.remote_port { case 53, 1900, 3478, 3479, 5351, 5353, 41641: return false }
	if f.lookup.asked_at > 0 || f.hello != nil && f.hello.name != "" || !address_is_outside(f.remote) do return false
	if f.state != .Blocked && now - f.started <= NAME_WAIT do return false
	return !e.answered[0][f.remote] && !e.answered[1][f.remote]
}

// A connection that nobody answered says little.
@(private = "file")
has_happened :: proc(f: ^Flow) -> bool { return flow_bytes(f) > 0 || f.state == .Blocked }

// Looks at a connection again when something about it is new, and sets its flags and findings. Both are allocated with the
// context's allocator, like the rest of it. `policy` may be nil. Findings that need to be seen as they happen stay: what was
// sent, what came like clockwork, what went around a VPN.
examiner_look :: proc(e: ^Examiner, f: ^Flow, policy: ^Firewall_Policy, now: Moment) {
	default := FIREWALL_DEFAULT
	policy := policy != nil ? policy : &default
	p := f.program
	is_outside := address_is_outside(f.remote)
	goes_out := is_outside && !f.is_inbound
	to := flow_destination(f)
	name := f.host
	if name == "" && f.hello != nil do name = f.hello.name

	found := make([dynamic]Finding, context.temp_allocator)
	is_pinned := look_at_program(e, f, &found, goes_out)

	if is_bare(e, f, now) do find(&found, .Bare_Address, .Warning, "Direct IP without DNS",
		"Connected directly to %s:%d with no preceding DNS lookup or TLS SNI.", address_text(f.remote), f.remote_port)
	if name != "" && !flow_is_lookup(f) {
		place := strings.to_lower(name, context.temp_allocator)
		if places, knows := e.habits[app_of(p).id]; knows && len(places) > 0 && place not_in places {
			find(&found, .First_Time, .Note, "New destination for app", "First observed connection from %s to %s.", p.name, place)
		}
	}
	if is_outside && is_in_the_open(f) do find(&found, .Not_Encrypted, .Warning, "Unencrypted HTTP", "Traffic to %s:%d is sent in cleartext without TLS.", to, f.remote_port)
	if has_sent_more(f) do find(&found, .Sent_More, .Warning, "High upload ratio",
		"Sent %s vs %s received (%.1f× outbound).", words_bytes(f.out), words_bytes(f.inn), f64(f.out) / f64(max(f.inn, 1)))
	if goes_out && has_happened(f) && !(f.transport == .UDP && f.remote_port >= 1024) && !is_usual_port(f.remote_port) {
		find(&found, .Unusual_Port, .Note, fmt.tprintf("Non-standard port %d", f.remote_port),
			"Outbound %s traffic to non-standard port %d.", f.transport == .TCP ? "TCP" : "UDP", f.remote_port)
	}
	keep(f, &found, {.On_Schedule})
	look_at_lists(f, &found, policy, name, to)
	if f.blocked_by != "" && !f.is_switched {
		is_blocked := f.state == .Blocked
		find(&found, .Rule_Matched, is_blocked ? .Warning : .Note, is_blocked ? "Blocked by Firewall" : "Matched Rule", "Matched rule: %s.", f.blocked_by)
	}
	keep(f, &found, {.Secret_Sent})
	if goes_out do look_for_private_lookups(f, &found, name, to)

	was_burst := false
	for x in f.findings do if is_burst(x) { append(&found, x); was_burst = true }
	if !was_burst {
		asked, kind := name, ""
		if q := f.question; q != nil && q.name != "" do asked, kind = q.name, q.kind
		if odd, ok := name_examine(asked, kind); ok {
			append(&found, Finding{odd.flag, odd.severity, odd.flag == .Lookup_Tunnel ? "Potential DNS tunneling" : "Suspicious algorithmic domain (DGA)", odd.detail})
		}
	}
	if is_outside && f.hello != nil do look_at_greeting(f.hello, &found, to, now)
	if goes_out && !is_pinned do look_at_file(f, &found)
	look_around_vpn(e, f, &found, goes_out, to)
	look_at_running(f, &found, is_outside, to)
	if f.is_abridged {
		// What was said isn't here any more, but it was looked at when it was.
		for flag in ([?]Flag{.Not_Encrypted, .Private_Lookups}) do if !has_finding(found[:], flag) do keep(f, &found, {flag})
	}
	findings_set(f, found[:])
}

@(private = "file")
find :: proc(found: ^[dynamic]Finding, flag: Flag, severity: Severity, title, detail: string, args: ..any) {
	append(found, Finding{flag, severity, title, fmt.tprintf(detail, ..args)})
}

@(private = "file")
has_finding :: proc(list: []Finding, flag: Flag) -> bool {
	for x in list do if x.flag == flag do return true
	return false
}

@(private = "file")
keep :: proc(f: ^Flow, found: ^[dynamic]Finding, flags: Flags) {
	for x in f.findings do if x.flag in flags do append(found, x)
	// A record from before findings were kept only has the flag.
	if .On_Schedule in flags & f.flags && !has_finding(found[:], .On_Schedule) do append(found, Finding{flag = .On_Schedule, severity = .Warning, title = "Periodic beaconing"})
}

@(private = "file")
is_burst :: proc(x: Finding) -> bool { return x.flag == .Lookup_Tunnel && strings.has_prefix(x.detail, "Observed ") }

FINDING_LONGEST :: 1_000

@(private = "file")
finding_add :: proc(f: ^Flow, flag: Flag, severity: Severity, title, detail: string) {
	allocator := f.findings.allocator.procedure != nil ? f.findings.allocator : context.allocator
	if f.findings.allocator.procedure == nil do f.findings.allocator = allocator
	append(&f.findings, Finding{flag, severity, strings.clone(title, allocator), visible(detail, FINDING_LONGEST, allocator)})
	f.flags += {flag}
}

// Most looks find what the last one did. Then nothing is allocated.
@(private = "file")
findings_set :: proc(f: ^Flow, found: []Finding) {
	is_same := len(found) == len(f.findings)
	for &x, i in found {
		x.title, x.detail = visible(x.title, FINDING_LONGEST), visible(x.detail, FINDING_LONGEST)
		if is_same && x != f.findings[i] do is_same = false
	}
	if is_same do return
	old := f.findings
	f.findings, f.flags = {}, {}
	for x in found do finding_add(f, x.flag, x.severity, x.title, x.detail)
	for x in old { delete(x.title, old.allocator); delete(x.detail, old.allocator) }
	delete(old)
}

// ── The program ──

// Whether the file is the one the reader trusts. Then nobody has to vouch for it.
@(private = "file")
look_at_program :: proc(e: ^Examiner, f: ^Flow, found: ^[dynamic]Finding, goes_out: bool) -> (is_pinned: bool) {
	p := f.program
	if sum, has := e.pins[p.path]; has && p.path != "" && p.sha256 != "" {
		is_pinned = sum == p.sha256
		if !is_pinned do find(found, .File_Changed, .Serious, "Pinned binary modified on disk",
			"%s (%s) SHA-256 changed from %s… to %s….", p.name, p.path, sum[:min(12, len(sum))], p.sha256[:min(12, len(p.sha256))])
	}
	if is_pinned do return
	#partial switch p.signer.kind {
	case .Nobody:
		when ODIN_OS == .Linux do find(found, .Unsigned, .Note, "Not from a package", "No package that is installed here has %s in it.", p.path)
		else do find(found, .Unsigned, ODIN_OS == .Darwin ? .Serious : .Warning, "Unsigned binary", "%s has no valid code signature.", p.name)
	case .Ad_Hoc:
		when ODIN_OS == .Linux do find(found, .Ad_Hoc, .Serious, "Changed since it was installed", "%s isn’t the file that the package %s brought.", p.path, p.signer.id)
		else do find(found, .Ad_Hoc, .Warning, "Ad-hoc signed binary", "%s is ad-hoc signed without a verified Apple or Developer ID identity.", p.name)
	}
	return
}

@(private = "file")
is_vouched_for :: proc(p: ^Program) -> bool { return p.signer.kind == .System || p.signer.kind == .Developer }

@(private = "file")
look_at_file :: proc(f: ^Flow, found: ^[dynamic]Finding) {
	p := f.program
	if p.path == "" do return
	if place := odd_place_of(p.path); place != "" do find(found, .Odd_Place, .Serious, "Suspicious execution path", "%s executed from %s (%s).", p.name, place, p.path)
	if p.origin != "" do find(found, .Downloaded, .Warning, "Quarantined binary networking", "%s still carries " + OS_NAME + " quarantine metadata: %s.", p.name, p.origin)
	// While nobody has looked who signed it, there is nothing to say.
	if p.signer.kind == .Unknown || is_vouched_for(p) || p.changed_at == 0 || is_workshop(p.path) do return
	if age := f.started - p.changed_at; age >= 0 && age <= 600 {
		find(found, .Just_Made, .Warning, "Newly created binary networking", "%s was written to disk ~%dm before making an outbound connection (%s).", p.name, max(1, int(age / 60)), p.path)
	}
}

@(private = "file")
look_at_running :: proc(f: ^Flow, found: ^[dynamic]Finding, is_outside: bool, to: string) {
	p := f.program
	switch {
	case len(p.injected) > 0:
		find(found, .Injected, .Serious, "Dynamic library injection (" + LOADER + ")", "%s was launched with " + LOADER + " injection/override: %s.",
			p.name, strings.join(p.injected[:min(3, len(p.injected))], ", ", context.temp_allocator))
	case ODIN_OS == .Linux && p.is_changed == .Yes:
		find(found, .Injected, .Warning, FILE_IS_GONE, "%s (pid %d) runs from a file that was deleted since: %s.", p.name, p.pid, p.path)
	case p.is_changed == .Yes && is_vouched_for(p):
		find(found, .Injected, .Serious, "Runtime code signature invalidated", "%s is signed on disk, but " + OS_NAME + " says that the running code (pid %d) no longer matches its signature.", p.name, p.pid)
	case p.is_debugged == .Yes && is_vouched_for(p) && is_outside:
		find(found, .Injected, .Warning, "Process running under debugger", "%s (pid %d) has a debugger attached while contacting external host %s.", p.name, p.pid, to)
	}
}

FILE_IS_GONE :: "The running file is gone"

@(private = "file")
LOADER :: "DYLD" when ODIN_OS == .Darwin else "LD_PRELOAD"

is_odd_place :: proc(path: string) -> bool { return odd_place_of(path) != "" }

// Where a program lies that has no business lying there, or "". Lives until the end of the call from outside.
odd_place_of :: proc(path: string) -> string {
	if path == "" do return ""
	when ODIN_OS == .Windows {
		p, _ := strings.replace_all(strings.to_lower(path, context.temp_allocator), "\\", "/", context.temp_allocator)
		if strings.contains(p, "/downloads/") do return "Downloads folder"
		for part in ([?]string{"/appdata/local/temp/", "/windows/temp/", "/users/public/", "/$recycle.bin/"}) do if strings.contains(p, part) {
			return fmt.tprintf("temporary/shared directory '%s'", part)
		}
	} else {
		for start in ([?]string{"/Applications/", "/System/", "/usr/", "/Library/", "/opt/homebrew/", "/snap/", "/nix/store/"}) do if strings.has_prefix(path, start) do return ""
		if is_workshop(path) do return ""
		for start in ([?]string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/Users/Shared/"}) do if strings.has_prefix(path, start) {
			return fmt.tprintf("temporary/shared directory '%s'", start)
		}
		if strings.contains(path, "/Downloads/") do return "Downloads folder"
		if name := file_name(path); len(name) > 1 && name[0] == '.' do return fmt.tprintf("hidden dotfile binary '%s'", name)
	}
	return ""
}

@(private = "file", rodata)
WORKSHOPS := [?]string{
	"/DerivedData/", "/.build/", "/target/debug/", "/target/release/", "/opt/homebrew/", "/usr/local/Cellar/", "/.cargo/", "/.rustup/", "/.nvm/", "/.pyenv/",
	"/.local/", "/.claude/", "/.codex/", "/.gemini/", "/.vscode/", "/.cursor/", "/.antigravity/", "/node_modules/", "/.mount_",
}

// Where people build their own programs, and where their tools put some.
@(private = "file")
is_workshop :: proc(path: string) -> bool {
	p := path
	when ODIN_OS == .Windows do p, _ = strings.replace_all(path, "\\", "/", context.temp_allocator)
	for part in WORKSHOPS do if strings.contains(p, part) do return true
	return false
}

// ── Where it went ──

// A connection to a name server, or one that asked something.
flow_is_lookup :: proc(f: ^Flow) -> bool { return f.question != nil || f.remote_port == 53 || f.remote_port == 5353 }

@(private = "file")
is_in_the_open :: proc(f: ^Flow) -> bool {
	for x in f.exchanges do if x.is_decrypted do return false
	return len(f.exchanges) > 0 || f.remote_port == 80 && flow_bytes(f) > 0 && !f.greeting
}

@(private = "file")
is_usual_port :: proc(port: u16) -> bool {
	switch port {
	case 22, 53, 80, 123, 143, 443, 465, 587, 853, 993, 995, 1900, 3000, 3478, 3479, 5000, 5222, 5223, 5228, 5351, 5353, 8000, 8080, 8443, 41641: return true
	}
	return false
}

@(private = "file")
look_at_lists :: proc(f: ^Flow, found: ^[dynamic]Finding, policy: ^Firewall_Policy, name, to: string) {
	if list, site, ok := list_match(name, policy.own_sites); ok {
		if policy.lists[list] == .Off do return
		is_harmful := list == .Harmful
		find(found, is_harmful ? .Harmful : .Tracker, is_harmful ? .Serious : .Warning, is_harmful ? "Threat intelligence match" : LIST_NAMES[list], "Matched %s in %s.", site, LIST_NAMES[list])
		return
	}
	// A name of the site's own that only stands for a tracker's.
	behind :: proc(found: ^[dynamic]Finding, policy: ^Firewall_Policy, hop, to: string) -> bool {
		list, site, ok := list_match(hop, policy.own_sites)
		if !ok || policy.lists[list] == .Off do return false
		find(found, .Hidden_Name, list == .Harmful ? .Serious : .Warning, strings.concatenate({"CNAME-cloaked ", LIST_NAMES[list]}, context.temp_allocator),
			"%s silently CNAME-redirects to %s (matched %s in %s).", to, hop, site, LIST_NAMES[list])
		return true
	}
	for hop in f.cnames do if behind(found, policy, hop, to) do return
	if len(f.cnames) == 0 && f.question != nil do for a in f.question.answers do if a.kind == "CNAME" && behind(found, policy, a.value, to) do return
}

// Lookups that go past the system, so that nobody sees them, Ice included.
@(private = "file")
look_for_private_lookups :: proc(f: ^Flow, found: ^[dynamic]Finding, name, to: string) {
	if is_name_service(f.program) do return
	add :: proc(found: ^[dynamic]Finding, protocol, provider, reason: string) {
		append(found, Finding{.Private_Lookups, .Warning, fmt.tprintf("%s bypass (%s)", protocol, provider), reason})
	}
	provider_or :: proc(f: ^Flow, host: string) -> string {
		if p := name_server_called(host); p != "" do return p
		if p := name_server_at(f.remote); p != "" do return p
		return host
	}
	if f.remote_port == 853 {
		protocol := f.transport == .UDP ? "DoQ" : "DoT"
		add(found, protocol, provider_or(f, to), fmt.tprintf("Direct %s connection on port 853 to %s, bypassing " + OS_NAME + " system DNS.", protocol, to))
		return
	}
	for &x in f.exchanges do if is_lookup_request(&x) {
		host := x.host != "" ? x.host : to
		add(found, "DoH", provider_or(f, host), fmt.tprintf("RFC 8484 DNS-over-HTTPS request (%s %s) to %s.", x.method, x.path, host))
		return
	}
	if f.remote_port != 443 do return
	if p := name_server_called(name); p != "" {
		add(found, "DoH", p, fmt.tprintf("Encrypted DNS endpoint %s contacted directly over port 443, bypassing system DNS visibility.", name))
	} else if p = name_server_at(f.remote); p != "" && (name == "" || name == address_text(f.remote)) {
		add(found, "DoH", p, fmt.tprintf("Direct HTTPS/QUIC connection to public DNS resolver %s:443 (%s).", address_text(f.remote), p))
	}
}

@(private = "file")
is_lookup_request :: proc(x: ^Exchange) -> bool {
	PATH, KIND :: "/dns-query", "application/dns-message"
	if len(x.path) >= len(PATH) && strings.equal_fold(x.path[:len(PATH)], PATH) && (len(x.path) == len(PATH) || x.path[len(PATH)] == '?') do return true
	for h in x.request_headers do if strings.equal_fold(h.name, "accept") || strings.equal_fold(h.name, "content-type") {
		if strings.contains(strings.to_lower(h.value, context.temp_allocator), KIND) do return true
	}
	for h in x.answer_headers do if strings.equal_fold(h.name, "content-type") && strings.contains(strings.to_lower(h.value, context.temp_allocator), KIND) do return true
	return false
}

// The part of the system that looks names up for everybody may do so however it was set up.
@(private = "file")
is_name_service :: proc(p: ^Program) -> bool {
	name := strings.to_lower(p.file_name != "" ? p.file_name : p.name, context.temp_allocator)
	when ODIN_OS == .Darwin do return name == "mdnsresponder" || name == "mdnsresponderhelper"
	else when ODIN_OS == .Windows do return p.is_system && name == "svchost.exe"
	else {
		switch name { case "systemd-resolved", "systemd-resolve", "dnsmasq", "unbound", "dnscrypt-proxy", "stubby", "nscd": return strings.has_prefix(p.path, "/usr/") || strings.has_prefix(p.path, "/lib/") }
		return false
	}
}

@(private = "file")
Name_Server :: struct { place, provider: string }

@(private = "file", rodata)
NAME_SERVERS := [?]Name_Server{
	{"dns.google", "Google Public DoH"}, {"dns.google.com", "Google Public DoH"},
	{"mozilla.cloudflare-dns.com", "Cloudflare Firefox DoH"}, {"chrome.cloudflare-dns.com", "Cloudflare Chrome DoH"},
	{"security.cloudflare-dns.com", "Cloudflare Security DoH"}, {"family.cloudflare-dns.com", "Cloudflare Family DoH"},
	{"cloudflare-dns.com", "Cloudflare DoH"}, {"one.one.one.one", "Cloudflare DoH"},
	{"dns.quad9.net", "Quad9 DoH"}, {"dns9.quad9.net", "Quad9 DoH"}, {"dns10.quad9.net", "Quad9 DoH"}, {"dns11.quad9.net", "Quad9 DoH"},
	{"doh.opendns.com", "OpenDNS DoH"}, {"doh.umbrella.com", "Cisco Umbrella DoH"}, {"dns.nextdns.io", "NextDNS DoH"},
	{"dns.adguard-dns.com", "AdGuard DoH"}, {"dns.adguard.com", "AdGuard DoH"}, {"doh.mullvad.net", "Mullvad DoH"}, {"dns.mullvad.net", "Mullvad DoH"},
	{"doh.cleanbrowsing.org", "CleanBrowsing DoH"}, {"freedns.controld.com", "Control D DoH"}, {"dns.controld.com", "Control D DoH"},
	{"doh.dns.sb", "DNS.SB DoH"}, {"dns.alidns.com", "AliDNS DoH"}, {"doh.pub", "DNSPod DoH"},
}

@(private = "file", rodata)
NAME_SERVER_ADDRESSES := [?]Name_Server{
	{"1.1.1.1", "Cloudflare DoH"}, {"1.0.0.1", "Cloudflare DoH"}, {"8.8.8.8", "Google Public DoH"}, {"8.8.4.4", "Google Public DoH"},
	{"9.9.9.9", "Quad9 DoH"}, {"149.112.112.112", "Quad9 DoH"}, {"208.67.222.222", "OpenDNS DoH"}, {"208.67.220.220", "OpenDNS DoH"},
	{"94.140.14.14", "AdGuard DoH"}, {"94.140.15.15", "AdGuard DoH"},
	{"2606:4700:4700::1111", "Cloudflare DoH"}, {"2606:4700:4700::1001", "Cloudflare DoH"},
	{"2001:4860:4860::8888", "Google Public DoH"}, {"2001:4860:4860::8844", "Google Public DoH"}, {"2620:fe::fe", "Quad9 DoH"}, {"2620:fe::9", "Quad9 DoH"},
}

@(private = "file")
name_server_called :: proc(host: string) -> string {
	if host == "" do return ""
	for s in NAME_SERVERS do if is_site_like(host, s.place) do return s.provider
	return ""
}

@(private = "file")
name_server_at :: proc(a: Address) -> string {
	text := address_text(a)
	for s in NAME_SERVER_ADDRESSES do if s.place == text do return s.provider
	return ""
}

// ── The greeting and the certificate ──

@(private = "file")
Known_Greeting :: struct { ja4, name: string, severity: Severity, detail: string }

// How some tools begin an encrypted connection (JA4, by FoxIO). Ordinary programs that are in the Swift catalog as well only
// have a name there and no finding, so they aren't here.
@(private = "file", rodata)
KNOWN_GREETINGS := [?]Known_Greeting{
	{"t13d190900_9dc949149365_97f8aa674fd9", "Sliver C2 (Go TLS)", .Serious, "Matches public Sliver C2 Go TLS implant JA4 signature."},
	{"t12d190800_d83cc789557e_16bbda4055b2", "Cobalt Strike Beacon", .Serious, "Matches known Cobalt Strike Beacon TLS ClientHello JA4."},
	{"t12d131100_f57a46bbacb6_e5627efa2ab1", "Metasploit / Meterpreter", .Serious, "Matches Metasploit reverse_https TLS ClientHello JA4."},
	{"t12d170700_5b57614c22b0_3b5074b1b5d0", "AsyncRAT / .NET Implant", .Serious, "Matches AsyncRAT TLS ClientHello JA4 signature."},
	{"t12d201200_2b729b4bf6f3_9e2b98c3f184", "IcedID / BokBot", .Serious, "Matches IcedID malware loader JA4 fingerprint."},
	{"t12d150900_8daaf6152771_b0da82dd1658", "QakBot / QBot", .Serious, "Matches QakBot C2 TLS JA4 fingerprint."},
	{"t13d1516h2_8daaf6152771_02713d6af862", "Nuclei / Go Scanner", .Warning, "Matches ProjectDiscovery Nuclei / Go security scanner JA4."},
}

// What a greeting is known as, or "".
greeting_name :: proc(ja4: string) -> string {
	for g in KNOWN_GREETINGS do if strings.equal_fold(g.ja4, strings.trim_space(ja4)) do return g.name
	return ""
}

@(private = "file")
look_at_greeting :: proc(h: ^Hello, found: ^[dynamic]Finding, to: string, now: Moment) {
	TITLE :: "Suspicious TLS fingerprint: "
	is_known := false
	for g in KNOWN_GREETINGS do if strings.equal_fold(g.ja4, strings.trim_space(h.ja4)) {
		append(found, Finding{.Odd_Greeting, g.severity, strings.concatenate({TITLE, g.name}, context.temp_allocator), g.detail})
		is_known = true
	}
	// "t13d1516h2": the transport, the version, whether there is a name, how many ciphers and extensions, and the protocol.
	if j := strings.to_lower(strings.trim_space(h.ja4), context.temp_allocator); !is_known && strings.index_byte(j, '_') == 10 {
		two :: proc(s: string) -> int { return s[0] >= '0' && s[0] <= '9' && s[1] >= '0' && s[1] <= '9' ? int(s[0] - '0') * 10 + int(s[1] - '0') : 99 }
		version, ciphers, extensions := j[1:3], two(j[4:]), two(j[6:])
		switch {
		case version == "10" || version == "11":
			find(found, .Odd_Greeting, .Warning, fmt.tprintf(TITLE + "Deprecated TLS 1.%c Stack", version[1]), "Outbound ClientHello negotiated obsolete TLS 1.%c (JA4 %s).", version[1], j)
		case j[3] == 'i' && ciphers <= 4 && extensions <= 3:
			find(found, .Odd_Greeting, .Warning, TITLE + "Minimal Raw-IP TLS Implant",
				"Bare-bones TLS ClientHello without SNI (%d ciphers, %d extensions, JA4 %s), characteristic of custom implants or raw sockets.", ciphers, extensions, j)
		}
	}
	c := h.certificate
	if c == nil do return
	subject := c.subject != "" ? c.subject : "unknown"
	days := int(math.floor((now - c.not_before) / 86_400))
	switch {
	case c.is_self_signed: find(found, .Odd_Certificate, .Serious, "Self-signed upstream certificate",
		"Server %s presented a self-signed certificate (CN=%s, SHA-256 %s…).", to, subject, c.sha256[:min(12, len(c.sha256))])
	case c.is_expired: find(found, .Odd_Certificate, .Serious, "Expired upstream certificate",
		"Server %s presented an expired/not-yet-valid certificate (CN=%s).", to, subject)
	case c.not_before > 0 && days >= 0 && days <= 2: find(found, .Odd_Certificate, .Note, fmt.tprintf("Newly issued TLS certificate (%dd old)", days),
		"Server %s is using a certificate issued within the last %d days by %s.", to, days, c.issuer != "" ? c.issuer : "unknown CA")
	}
}

// ── Around the VPN ──

@(private = "file")
look_around_vpn :: proc(e: ^Examiner, f: ^Flow, found: ^[dynamic]Finding, goes_out: bool, to: string) {
	if !e.tells_about_vpn do return
	// Whether a VPN is on is only known now. Of what is over it was said at the time, or it wasn't so.
	if f.state != .Active { keep(f, found, {.Around_VPN}); return }
	if !goes_out || f.is_vpn || f.network == "" || is_vpn_program(f.program) || !ways_have_vpn(&e.ways) do return
	find(found, .Around_VPN, .Warning, fmt.tprintf("Traffic bypassed active VPN (%s)", f.network),
		"%s sent outbound traffic to %s over physical interface %s while a VPN tunnel is active.", f.program.name, to, f.network)
}

// What the tunnel itself is made of has to go around it.
@(private = "file")
is_vpn_program :: proc(p: ^Program) -> bool {
	name, bundle := strings.to_lower(p.name, context.temp_allocator), strings.to_lower(p.bundle_id, context.temp_allocator)
	file := strings.trim_suffix(strings.to_lower(p.file_name, context.temp_allocator), ".exe")
	for word in ([?]string{"tailscale", "wireguard", "openvpn", "mullvad", "nordvpn", "protonvpn"}) {
		if strings.contains(name, word) || strings.contains(bundle, word) || strings.contains(file, word) do return true
	}
	switch file { case "mdnsresponder", "nesessionmanager", "charon", "charon-systemd", "systemd-resolved", "svchost": return true }
	return name == "mdnsresponder" || name == "nesessionmanager"
}

// ── Calls that come like clockwork ──

// Addresses are taken together by their neighbourhood, because a service answers from several.
@(private = "file")
beacon_note :: proc(e: ^Examiner, f: ^Flow) -> (every, jitter: f64, calls: int, ok: bool) {
	context.allocator = e.allocator
	place := strings.to_lower(f.host, context.temp_allocator)
	if place == "" do place = f.remote.is_v6 ? address_text(f.remote) : address_text({bytes = {0 = f.remote.bytes[0], 1 = f.remote.bytes[1], 2 = f.remote.bytes[2]}})
	key := strings.concatenate({app_of(f.program).id, "|", place}, context.temp_allocator)
	b, is_known := &e.beacons[key]
	if !is_known {
		if len(e.beacons) >= BEACONS_MAX {
			// The one called longest ago goes, never all at once.
			stalest: string
			at := math.INF_F64
			for k, v in e.beacons do if last := v.calls[v.n - 1]; last < at do stalest, at = k, last
			old, _ := delete_key(&e.beacons, stalest)
			delete(old)
		}
		e.beacons[strings.clone(key)] = {calls = {0 = f.started}, n = 1}
		return
	}
	// Several within a second are one call.
	if abs(f.started - b.calls[b.n - 1]) >= 1 {
		if b.n == BEACON_CALLS {
			copy(b.calls[:], b.calls[1:])
			b.n -= 1
		}
		b.calls[b.n] = f.started
		b.n += 1
	}
	s, is_regular := schedule_of(b.calls[:b.n])
	return s.every, s.jitter, b.n, is_regular
}

Schedule :: struct { every, jitter: f64 } // seconds, and how far off it is as a part of that

// Calls close together are one, measured from its first. An app that is busy for more than a tenth of the time isn't calling
// on a schedule.
schedule_of :: proc(calls: []Moment) -> (s: Schedule, ok: bool) {
	if len(calls) < 5 || len(calls) > BEACON_CALLS do return
	sorted: [BEACON_CALLS]Moment
	copy(sorted[:], calls)
	slice.sort(sorted[:len(calls)])
	gaps: [dynamic; BEACON_CALLS]f64
	start, busy := sorted[0], 0.0
	for i in 1 ..< len(calls) {
		gap := sorted[i] - sorted[i - 1]
		if gap < 5 { busy += gap; continue }
		if gap <= 7_500 do append(&gaps, sorted[i] - start)
		start = sorted[i]
	}
	if busy > 0.1 * (sorted[len(calls) - 1] - sorted[0]) || len(gaps) < 4 do return
	recent := gaps[max(0, len(gaps) - 10):]
	mean, spread := 0.0, 0.0
	for g in recent do mean += g / f64(len(recent))
	for g in recent do spread += (g - mean) * (g - mean) / f64(len(recent))
	s = {mean, math.sqrt(spread) / mean}
	return s, mean >= 5 && s.jitter <= 0.15
}
