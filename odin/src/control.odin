package ice

import "core:fmt"
import "core:slice"
import "core:strings"

// What the reader decided, and what follows from it: rules, what is read, questions that wait for an answer. It belongs to
// the main thread. Every change goes through `prefs_set`, which keeps it, tells the service, and has everything judged anew.

ASKS_MAX :: 8

Notice_Level :: enum u8 { Everything, Serious, Nothing }

Control :: struct {
	folder:        string, // where the preferences are, "" when nothing is kept
	prefs:         Preferences,
	is_demo:       bool,

	// The service
	presence:      Service_Presence,
	link:          ^Link,
	was_connected: bool,
	sight:         Sight,
	has_welcome:   bool,
	can:           Abilities,
	status:        Service_Status, // its text is owned
	setup:         Setup,

	asks:          [dynamic]Ask, // owned
	authority:     Authority,
	metrics_problem: string, // why the numbers aren’t shared
	is_trusted:    bool, // this computer trusts the authority
	reading_problem: string, // these are owned
	list_problem:  string,
	login_problem: string,
	remove_problem: string,

	update:        Update,
	told_missing, told_stopped: bool, // what the record was last told, for whoever asks in a terminal
	place:         Network_Place, // owned
	place_at:      f64, // when Ice looked last, on the frame's clock
	notices:       Notices,
}

control_make :: proc(folder: string, is_demo: bool) -> ^Control {
	c := new(Control)
	c.folder, c.is_demo = folder, is_demo
	is_known: bool
	if folder != "" do c.prefs, is_known = preferences_read(folder)
	if !is_known {
		c.prefs = wire_copy(Preferences{notifies = true, shows_rate = true, looks_for_updates = true, mode_away = .Rules, firewall = FIREWALL_DEFAULT, reading = reading_default()})
	}
	return c
}

control_free :: proc(c: ^Control) {
	if c.link != nil do link_close(c.link)
	wire_free(&c.prefs)
	for &a in c.asks do wire_free(&a)
	delete(c.asks)
	authority_free(&c.authority)
	wire_free(&c.status); wire_free(&c.place); wire_free(&c.update); notices_free(&c.notices)
	delete(c.metrics_problem); delete(c.reading_problem); delete(c.list_problem); delete(c.login_problem); delete(c.remove_problem); delete(c.setup.problem)
	free(c)
}

text_set :: proc(to: ^string, text: string) {
	fresh := strings.clone(text)
	delete(to^)
	to^ = fresh
}

// What the store goes by when it judges a connection.
prefs_apply :: proc(e: ^Explorer) {
	e.store.policy = &e.control.prefs.firewall
	examiner_set_pins(e.store.examiner, e.control.prefs.pins)
}

// Takes a copy of `fresh`, whose parts may well be those of the old one.
prefs_set :: proc(e: ^Explorer, fresh: Preferences) {
	c := e.control
	old := c.prefs
	c.prefs = wire_copy(fresh)
	is_firewall, is_reading := !wire_equal(old.firewall, c.prefs.firewall), !wire_equal(old.reading, c.prefs.reading)
	is_pins := !wire_equal(old.pins, c.prefs.pins)
	wire_free(&old)
	if c.folder != "" do preferences_write(c.folder, &c.prefs)
	if c.link != nil {
		if is_firewall do link_send(c.link, Set_Firewall{c.prefs.firewall})
		if is_reading do link_send(c.link, Set_Reading{c.prefs.reading})
	}
	if is_firewall || is_reading do reading_here_use(e)
	if is_firewall || is_pins do e.store.judges_again = true
	prefs_apply(e)
	ui.again = true
}

wire_equal :: proc(a, b: $T) -> bool {
	first, second := make([dynamic]u8, context.temp_allocator), make([dynamic]u8, context.temp_allocator)
	wire_put(&first, a); wire_put(&second, b)
	return string(first[:]) == string(second[:])
}

@(private = "file")
without :: proc(list: []string, text: string) -> []string {
	kept := make([dynamic]string, 0, len(list), context.temp_allocator)
	for t in list do if t != text do append(&kept, t)
	return kept[:]
}

@(private = "file")
with_text :: proc(list: []string, text: string) -> []string {
	kept := make([dynamic]string, 0, len(list) + 1, context.temp_allocator)
	for t in list do if t != text do append(&kept, t)
	append(&kept, text)
	slice.sort(kept[:])
	return kept[:]
}

// ── What this computer lets Ice do ──

// Ice's service answers, and this is something it can do here.
can :: proc(c: ^Control, ability: Ability) -> bool { return c.is_demo || READS_HERE && ability == .Read || c.has_welcome && ability in c.can }

// Without the service there is something to set up, and with it only what this system has no way for.
is_out_of_reach :: proc(c: ^Control, ability: Ability) -> bool { return !(READS_HERE && ability == .Read) && c.presence == .Unsupported || c.has_welcome && !can(c, ability) }

// ── Rules ──

MODE_WORDS := [Firewall_Mode]string{.Watch = "Only watch", .Ask = "Ask about new ones", .Rules = "Follow my rules", .Lockdown = "Lockdown"}
MODE_MEANING := [Firewall_Mode]string{
	.Watch = "Nothing is blocked, not even by your rules.",
	.Ask = "When an app goes somewhere new, its first try fails while Ice asks. After a yes the next try gets through. No answer means yes after 8 seconds." when ODIN_OS == .Windows else "Ice asks when an app goes somewhere new. No answer means yes after 8 seconds.",
	.Rules = "What your rules and lists block is blocked. Everything else goes through.",
	.Lockdown = "Only what a rule allows goes through.",
}
LIST_WORDS := [List_Kind]string{.Trackers = "Trackers", .Telemetry = "Usage reports", .Ads = "Ads", .Harmful = "Harmful sites", .Own = "Your list"}
LIST_ACTION_WORDS := [List_Action]string{.Off = "Ignore", .Tell = "Point out", .Block = "Block"}
RULE_ACTION_WORDS := [Rule_Action]string{.Allow = "Allow", .Block = "Block", .Tell = "Only point out"}
RULE_DIRECTION_WORDS := [Rule_Direction]string{.Any = "Both ways", .Out = "Going out", .In = "Coming in"}

set_mode :: proc(e: ^Explorer, mode: Firewall_Mode) {
	p := e.control.prefs
	p.firewall.mode = mode
	// A mode the reader chooses stands, wherever they are.
	p.held.has_before = false
	prefs_set(e, p)
}

// Whoever blocks something wants it blocked, here and once a network that isn't trusted is left.
@(private = "file")
follow_rules :: proc(p: ^Preferences) {
	if p.firewall.mode == .Watch do p.firewall.mode = .Rules
	if p.held.has_before && p.held.before == .Watch do p.held.before = .Rules
}

rule_add :: proc(e: ^Explorer, rule: Rule) -> (id: u64) {
	p := e.control.prefs
	rules := make([]Rule, len(p.firewall.rules) + 1, context.temp_allocator)
	rules[0] = rule
	if rules[0].id == 0 do rules[0].id = flow_id_new()
	rules[0].is_on, rules[0].created_at = true, explorer_now(e)
	copy(rules[1:], p.firewall.rules)
	p.firewall.rules = rules
	if rule.action == .Block do follow_rules(&p)
	id = rules[0].id
	prefs_set(e, p)
	return
}

rule_remove :: proc(e: ^Explorer, id: u64) {
	p := e.control.prefs
	rules := make([dynamic]Rule, 0, len(p.firewall.rules), context.temp_allocator)
	for r in p.firewall.rules do if r.id != id do append(&rules, r)
	p.firewall.rules = rules[:]
	prefs_set(e, p)
}

rule_turn :: proc(e: ^Explorer, id: u64, is_on: bool) {
	p := e.control.prefs
	p.firewall.rules = slice.clone(p.firewall.rules, context.temp_allocator)
	for &r in p.firewall.rules do if r.id == id do r.is_on = is_on
	prefs_set(e, p)
}

// The first that fits decides, so their order can be changed.
rule_move :: proc(e: ^Explorer, id: u64, delta: int) {
	p := e.control.prefs
	rules := slice.clone(p.firewall.rules, context.temp_allocator)
	for r, i in rules do if r.id == id {
		if to := i + delta; to >= 0 && to < len(rules) do slice.swap(rules, i, to)
		break
	}
	p.firewall.rules = rules
	prefs_set(e, p)
}

@(private = "file")
Before_Block :: struct { rule: u64, mode, elsewhere: Firewall_Mode }
@(private = "file")
before_block: Before_Block

@(private = "file")
say_blocked :: proc(e: ^Explorer, name: string, minutes: int, before: Before_Block) {
	before_block = before
	length := minutes == 0 ? "" : minutes == 60 ? " for an hour" : fmt.tprintf(" for %d minutes", minutes)
	say(e, fmt.tprintf("%s is blocked%s.", name, length), proc(e: ^Explorer) {
		// Also brings back the mode that the block may have changed.
		p := e.control.prefs
		p.held.before = before_block.elsewhere
		rules := make([dynamic]Rule, 0, len(p.firewall.rules), context.temp_allocator)
		for r in p.firewall.rules do if r.id != before_block.rule do append(&rules, r)
		p.firewall.rules, p.firewall.mode = rules[:], before_block.mode
		prefs_set(e, p)
	})
}

@(private = "file")
until :: proc(e: ^Explorer, minutes: int) -> Moment { return minutes == 0 ? 0 : explorer_now(e) + f64(minutes) * 60 }

block_host :: proc(e: ^Explorer, host: string, minutes: int) {
	name := strings.to_lower(strings.trim_space(host), context.temp_allocator)
	if name == "" do return
	rule := Rule{name = fmt.tprintf("Block %s", name), action = .Block, expires_at = until(e, minutes)}
	if _, is_address := address_parse(name); is_address do rule.address = name
	else do rule.site = name
	before := Before_Block{0, e.control.prefs.firewall.mode, e.control.prefs.held.before}
	before.rule = rule_add(e, rule)
	say_blocked(e, name, minutes, before)
}

block_app :: proc(e: ^Explorer, program: ^Program, minutes: int) {
	app := app_of(program)
	rule := Rule{name = fmt.tprintf("Block %s", app.name), action = .Block, direction = .Out, expires_at = until(e, minutes)}
	rule_concern(&rule, program)
	// Some programs end before anybody can ask who they were. A rule about nobody would be one about everybody.
	if rule.bundle_id == "" && rule.path == "" { say(e, "Ice doesn’t know which app this was, so it can’t block it."); return }
	before := Before_Block{0, e.control.prefs.firewall.mode, e.control.prefs.held.before}
	before.rule = rule_add(e, rule)
	say_blocked(e, app.name, minutes, before)
}

// The rule that would stop this connection if it were opened again.
blocking_rule :: proc(e: ^Explorer, f: ^Flow) -> u64 {
	now := explorer_now(e)
	for &r in e.control.prefs.firewall.rules {
		if r.action != .Block || !r.is_on || rule_is_over(&r, now) do continue
		if rule_fits(r, opening_of(f)) do return r.id
	}
	return 0
}

opening_of :: proc(f: ^Flow) -> Opening { return {program = f.program, host = f.host, aliases = f.cnames, remote = f.remote, port = f.remote_port, transport = f.transport, is_inbound = f.is_inbound} }

// Only what the name of the rule doesn't already say.
rule_words :: proc(r: ^Rule, now: Moment) -> string {
	if rule_is_over(r, now) do return fmt.tprintf("Over since %s", words_clock(r.expires_at, false))
	b := strings.builder_make(context.temp_allocator)
	name := strings.to_lower(r.name, context.temp_allocator)
	says := [?]string{
		r.bundle_id != "" ? r.bundle_id : file_name(r.path),
		r.signer.kind == .System ? "a part of the system" : r.signer.kind == .Team ? fmt.tprintf("signed by %s", r.signer.team) : "",
		r.site, r.address, r.port != 0 ? fmt.tprintf("port %d", r.port) : "",
		r.expires_at > 0 ? fmt.tprintf("until %s", words_clock(r.expires_at, false)) : "",
	}
	for s, i in says {
		if s == "" || i < 5 && strings.contains(name, strings.to_lower(s, context.temp_allocator)) do continue
		if strings.builder_len(b) > 0 do strings.write_string(&b, ", ")
		// Ice's own words start with a capital. A site or an app stays as it is written.
		strings.write_string(&b, strings.builder_len(b) == 0 && (i == 1 || i >= 4) ? words_capital(s) : s)
	}
	return strings.to_string(b)
}

set_list_action :: proc(e: ^Explorer, list: List_Kind, action: List_Action) {
	p := e.control.prefs
	p.firewall.lists[list] = action
	if action == .Block do follow_rules(&p)
	prefs_set(e, p)
}

own_list_add :: proc(e: ^Explorer, more: []string) {
	if len(more) == 0 { text_set(&e.control.list_problem, "No sites found in that."); return }
	p := e.control.prefs
	sites, fresh, dropped := list_join(p.firewall.own_sites, more)
	defer list_free(sites)
	p.firewall.own_sites = sites
	if p.firewall.lists[.Own] == .Off do p.firewall.lists[.Own] = .Tell
	prefs_set(e, p)
	words := fresh == 0 && dropped == 0 ? "Your list had all of them already." : fmt.tprintf("Added %s.", words_count(fresh, "site"))
	if dropped > 0 do words = fmt.tprintf("%s There was no room for %s more.", words, words_number(dropped))
	text_set(&e.control.list_problem, words)
}

learn_everything :: proc(e: ^Explorer) {
	fresh := examiner_learn(e.store.examiner, e.store.flows[:])
	list := make([dynamic]Baseline, context.temp_allocator)
	for h in examiner_habits(e.store.examiner) do for place in h.places do append(&list, Baseline{h.app, place})
	record_add_baselines(&app.record, list[:])
	e.store.judges_again = true
	say(e, fresh == 0 ? "Ice knew all of these places." : fmt.tprintf("Ice knows %s now.", words_count(fresh, "new place")))
}

// What was learned before, from the record.
habits_restore :: proc(e: ^Explorer) {
	list := make([dynamic]Habit, context.temp_allocator)
	places := make(map[string][dynamic]string, context.temp_allocator)
	for b in record_baselines(&app.record) {
		if b.app not_in places do places[b.app] = make([dynamic]string, context.temp_allocator)
		append(&places[b.app], b.site)
	}
	for id, known in places do append(&list, Habit{id, known[:]})
	examiner_set_habits(e.store.examiner, list[:])
}

own_list_empty :: proc(e: ^Explorer) {
	p := e.control.prefs
	p.firewall.own_sites = nil
	prefs_set(e, p)
	text_set(&e.control.list_problem, "")
}

// ── Reading along ──

is_reading_app :: proc(c: ^Control, program: ^Program) -> bool {
	r := &c.prefs.reading
	return program.bundle_id != "" && slice.contains(r.bundle_ids, program.bundle_id) || program.path != "" && slice.contains(r.paths, program.path)
}

@(private = "file")
lower_host :: proc(f: ^Flow) -> string { return strings.to_lower(flow_destination(f), context.temp_allocator) }

is_reading :: proc(c: ^Control, f: ^Flow) -> bool {
	return c.prefs.reading.is_on && (is_reading_app(c, f.program) || slice.contains(c.prefs.reading.sites, lower_host(f)))
}

// What the reader chose that makes Ice read connections like this one.
what_is_read :: proc(c: ^Control, f: ^Flow) -> string {
	return is_reading_app(c, f.program) ? fmt.tprintf("from %s", app_of(f.program).name) : fmt.tprintf("to %s", flow_destination(f))
}

read_stop :: proc(e: ^Explorer, f: ^Flow) {
	p := e.control.prefs
	r := &p.reading
	r.bundle_ids, r.paths, r.sites = without(r.bundle_ids, f.program.bundle_id), without(r.paths, f.program.path), without(r.sites, lower_host(f))
	prefs_set(e, p)
	say(e, fmt.tprintf("Ice no longer reads what %s says.", app_of(f.program).name))
}

// Reading needs a certificate this computer trusts. False while there is none, so that the caller can lead there.
read_start :: proc(e: ^Explorer, f: ^Flow, only_host: bool) -> bool {
	c := e.control
	if !c.is_trusted && !c.is_demo do return false
	p := c.prefs
	r := &p.reading
	r.is_on = true
	if only_host {
		host := lower_host(f)
		r.sites, r.except = with_text(r.sites, host), without(r.except, host)
	} else if f.program.bundle_id != "" {
		r.bundle_ids = with_text(r.bundle_ids, f.program.bundle_id)
	} else if f.program.path != "" {
		r.paths = with_text(r.paths, f.program.path)
	} else {
		say(e, "Ice doesn’t know which app this was, so it can’t read it.")
		return true
	}
	prefs_set(e, p)
	// An app that goes through a proxy doesn't use HTTP/3.
	suffix := f.transport != .UDP || READS_HERE ? "" : r.turns_http3 ? " by switching them to HTTP/2" : ", except over HTTP/3"
	say(e, fmt.tprintf("Ice reads new connections %s%s.", what_is_read(c, f), suffix))
	return true
}

Read_List :: enum { Apps, Paths, Sites, Except }

read_list_change :: proc(e: ^Explorer, list: Read_List, text: string, is_in: bool) {
	p := e.control.prefs
	r := &p.reading
	lists := [Read_List]^[]string{.Apps = &r.bundle_ids, .Paths = &r.paths, .Sites = &r.sites, .Except = &r.except}
	to := lists[list]
	to^ = is_in ? with_text(to^, text) : without(to^, text)
	// A site is either read or never read.
	if is_in && list == .Except do r.sites = without(r.sites, text)
	prefs_set(e, p)
}

read_ports :: proc(c: ^Control) -> []u16 { return len(c.prefs.reading.ports) > 0 ? c.prefs.reading.ports : READ_PORTS[:] }

read_port_change :: proc(e: ^Explorer, port: u16, is_in: bool) {
	ports := make([dynamic]u16, context.temp_allocator)
	for p in read_ports(e.control) do if p != port do append(&ports, p)
	if is_in do append(&ports, port)
	if len(ports) == 0 || len(ports) > READ_PORTS_MAX do return
	slice.sort(ports[:])
	p := e.control.prefs
	p.reading.ports = ports[:]
	prefs_set(e, p)
}

// ── Questions ──

ask_add :: proc(e: ^Explorer, ask: Ask) {
	c := e.control
	ask := ask
	for a in c.asks do if a.flow == ask.flow { wire_free(&ask); return }
	if len(c.asks) >= ASKS_MAX { wire_free(&c.asks[0]); ordered_remove(&c.asks, 0) }
	append(&c.asks, ask)
	ui.again = true
}

ask_over :: proc(e: ^Explorer, flow: u64) {
	for &a, i in e.control.asks do if a.flow == flow { wire_free(&a); ordered_remove(&e.control.asks, i); ui.again = true; return }
}

// Takes away the questions that have run out of time.
asks_tidy :: proc(e: ^Explorer) {
	now := explorer_now(e)
	#reverse for &a, i in e.control.asks do if a.expires_at <= now { wire_free(&a); ordered_remove(&e.control.asks, i); ui.again = true }
}

ask_answer :: proc(e: ^Explorer, flow: u64, allows, remembers: bool) {
	c := e.control
	at := -1
	for a, i in c.asks do if a.flow == flow do at = i
	if at < 0 do return
	asked := c.asks[at]
	ordered_remove(&c.asks, at)
	defer wire_free(&asked)
	app := app_of(asked.program)
	// A yes, or a rule, also answers for the other connections that wait for the same thing.
	#reverse for &a, i in c.asks do if (allows || remembers) && app_of(a.program).id == app.id && a.host == asked.host && a.remote == asked.remote && a.port == asked.port {
		answer_give(c, {a.flow, allows, false})
		wire_free(&a)
		ordered_remove(&c.asks, i)
	}
	// A rule about a program nobody knew would be one about every program.
	is_known := asked.program.bundle_id != "" || asked.program.path != ""
	if remembers && !is_known do say(e, "Ice doesn’t know which app this was, so it can’t keep the answer.")
	if remembers && is_known {
		host := asked.host != "" ? asked.host : address_text(asked.remote)
		rule := Rule{name = fmt.tprintf("%s %s to %s", allows ? "Allow" : "Block", app.name, host), action = allows ? .Allow : .Block, direction = .Out, port = asked.port}
		if asked.host != "" do rule.site = host
		else do rule.address = host
		rule_concern(&rule, asked.program)
		answered_rule = rule_add(e, rule)
		say(e, fmt.tprintf(allows ? "%s may always reach %s." : "%s can’t reach %s any more.", app.name, host), proc(e: ^Explorer) { rule_remove(e, answered_rule) })
	}
	answer_give(c, {asked.flow, allows, remembers})
	ui.again = true
}

@(private = "file")
answer_give :: proc(c: ^Control, answer: Give_Answer) {
	if !reading_here_answer(answer.flow, answer.allows) && c.link != nil do link_send(c.link, answer)
}

@(private = "file")
answered_rule: u64

// ── If something can't get online ──

let_everything_through :: proc(e: ^Explorer) {
	p := e.control.prefs
	p.firewall.mode, p.reading.is_on = .Watch, false
	p.held.has_before = false
	prefs_set(e, p)
	if e.control.link != nil do link_send(e.control.link, Stop_Capture{})
	say(e, "Everything goes through now.")
}

// ── What the service says ──

control_link :: proc(e: ^Explorer, wake_kind: u32) {
	c := e.control
	c.presence = service_presence()
	if c.folder != "" && len(c.authority.key) == 0 {
		ok: bool
		problem: string
		if c.authority, ok, problem = authority_load(c.folder); ok do c.is_trusted = authority_is_trusted(c.authority)
		else do text_set(&c.reading_problem, problem)
	}
	sight_begin(e)
	reading_here_use(e)
	if c.presence == .Unsupported || c.link != nil do return
	c.link = link_open(wake_kind)
}

// Takes what came over the line, and gives the events to the store.
control_take :: proc(e: ^Explorer) {
	c := e.control
	if c.link == nil do return
	replies := link_take(c.link)
	defer delete(replies)
	for reply in replies {
		reply := reply
		switch r in reply {
		case Welcome:
			if !c.has_welcome do sight_served(e, r.started)
			c.has_welcome, c.can = true, r.can
			link_send(c.link, Set_Firewall{c.prefs.firewall})
			link_send(c.link, Set_Reading{c.prefs.reading})
			if c.is_trusted && !READS_HERE do link_send(c.link, Set_Authority{c.authority.certificate, c.authority.key})
			link_send(c.link, Set_Watched{true})
			e.store.sees = {connections = true, names = .Names in r.can, amounts = .Amounts in r.can}
			setup_connected(e)
			reading_here_use(e)
		case Batch:
			for event in r.events {
				if reading_here_hides(event) { event_free(event); continue }
				if f, is_flow := event.(^Flow); is_flow do f.is_served = true
				store_apply(e.store, event)
			}
			delete(r.events)
			link_send(c.link, Got_Batch{r.number})
			continue // the store has what was in it
		case Service_Status:
			wire_free(&c.status)
			c.status = r
			metrics_note_service(r)
			continue
		case Ask:
			ask_add(e, r)
			continue
		case Ask_Is_Over: ask_over(e, r.flow)
		case Packet_Batch:
			packets_came(e, r.packets)
			link_send(c.link, Got_Packets{r.number})
		case Capture_Status: packets_told(e, r)
		case Done_Forgetting: setup_forgotten(e)
		}
		wire_free(&reply)
	}
	is_connected := link_is_connected(c.link)
	if c.was_connected && !is_connected {
		c.has_welcome, c.can = false, {}
		sight_lost(e)
		reading_here_use(e)
	}
	c.was_connected = is_connected
	ui.again = true
}

// ── Trust ──

// The certificate is made only when somebody wants to read. Then the system asks whether it may be trusted.
trust_begin :: proc(e: ^Explorer) {
	c := e.control
	if !may_change_things(e) do return
	text_set(&c.reading_problem, "")
	if len(c.authority.key) == 0 {
		fresh, problem := authority_make()
		if problem == "" && c.folder != "" do problem = authority_save(c.folder, fresh)
		if problem != "" { authority_free(&fresh); text_set(&c.reading_problem, problem); return }
		c.authority = fresh
	}
	trusting = c.authority
	task_start(.Trust, proc(t: ^Task) { t.problem = strings.clone(authority_trust(trusting)) })
}

@(private = "file")
trusting: Authority // doesn't change while the task runs

trust_done :: proc(e: ^Explorer, problem: string) {
	c := e.control
	text_set(&c.reading_problem, problem)
	c.is_trusted = authority_is_trusted(c.authority)
	if READS_HERE do reading_here_use(e)
	else if c.is_trusted && c.link != nil do link_send(c.link, Set_Authority{c.authority.certificate, c.authority.key})
}
