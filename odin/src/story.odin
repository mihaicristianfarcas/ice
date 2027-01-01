package ice

import "core:fmt"
import "core:mem/virtual"
import "core:strings"

// One connection from start to finish: the stops along its line, and the same thing as a sentence, like IceKit's
// FlowStory. Only what was seen is told. A time that wasn't recorded is left out rather than guessed.

Stop_Kind :: enum u8 { None, Started, Looked_Up, Connected, Secured, Talked, Ended }
Tone :: enum u8 { Plain, Attention, Danger }

Fact :: struct { label, value: string }

Stop :: struct {
	kind:           Stop_Kind,
	label, time:    string,
	headline:       string,
	facts, details: []Fact,
	flags:          Flags,
	tone:           Tone,
}

Phrase :: struct { text: string, stop: Stop_Kind }

Story :: struct {
	app:      App_Party,
	site:     Site_Party,
	host:     string,
	stops:    []Stop,
	sentence: []Phrase,
}

// What the page about one connection shows. Everything in it lives in its arena.
Trace :: struct {
	arena:    virtual.Arena,
	flow_id:  u64,
	is_open:  bool,
	story:    Story,
	bars:     [TRACE_BARS]Bar,
	axis:     Axis,
	siblings: []u64,
	position: int,
}

trace_free :: proc(t: ^Trace) {
	if t == nil do return
	virtual.arena_destroy(&t.arena)
	free(t)
}

trace_make :: proc(s: ^Store, f: ^Flow, now: Moment) -> ^Trace {
	// What was said may only be in the record by now.
	record_fill(&app.record, s, f)
	t := new(Trace, s.allocator)
	_ = virtual.arena_init_growing(&t.arena, 64 * 1024)
	context.allocator = virtual.arena_allocator(&t.arena)
	t.flow_id, t.is_open = f.id, f.state == .Active
	t.story = story_make(s, f, now)
	t.bars, t.axis = flow_bars(f, now)
	t.siblings = siblings_of(s, f)
	for id, i in t.siblings do if id == f.id do t.position = i
	return t
}

sentence_text :: proc(sentence: []Phrase, allocator := context.temp_allocator) -> string {
	b := strings.builder_make(allocator)
	for p in sentence do strings.write_string(&b, p.text)
	return strings.to_string(b)
}

flag_home :: proc(f: Flag) -> Stop_Kind {
	switch f {
	case .Odd_Place, .Unsigned, .Ad_Hoc, .File_Changed, .Downloaded, .Just_Made, .Injected: return .Started
	case .Private_Lookups, .Lookup_Tunnel, .Odd_Name, .Hidden_Name: return .Looked_Up
	case .Not_Encrypted, .Odd_Greeting, .Odd_Certificate: return .Secured
	case .On_Schedule, .Sent_More, .Secret_Sent: return .Talked
	case .Bare_Address, .Unusual_Port, .First_Time, .Tracker, .Harmful, .Around_VPN: return .Connected
	case .Rule_Matched: return .Ended
	}
	return .Connected
}

@(private = "file")
Privacy :: enum { Unknown, Encrypted, Open }

@(private = "file")
Telling :: struct {
	store:    ^Store,
	f:        ^Flow,
	now:      Moment,
	start:    Moment,
	app:      string,
	host:     string,
	network:  string, // "" when unknown
	is_fresh: bool, // the lookup happened for this connection, rather than its answer being used again
	is_lookup: bool, // it only asked a name server for a name
	shown:    bit_set[Stop_Kind],
	privacy:  Privacy,
}

// Allocates with the context's allocator.
story_make :: proc(s: ^Store, f: ^Flow, now: Moment) -> Story {
	t := Telling{store = s, f = f, now = now, start = f.started, network = f.owner.organization}
	app := app_clone(app_of(f.program))
	site := site_of(f)
	t.app = app.name
	t.host = strings.clone(flow_destination(f))
	t.is_fresh = f.lookup.asked_at > 0 && f.started - f.lookup.asked_at < 2
	if t.is_fresh do t.start = min(f.started, f.lookup.asked_at)

	switch f.remote_port {
	case 443, 22, 993, 853, 5223: if !is_silent(&t) || f.is_uncounted do t.privacy = .Encrypted
	case 80: if !is_silent(&t) do t.privacy = .Open
	}
	t.is_lookup = f.question != nil
	if .Not_Encrypted in f.flags do t.privacy = .Open
	for x in f.exchanges do if !x.is_decrypted do t.privacy = .Open
	if f.greeting || f.hello != nil || f.is_read do t.privacy = .Encrypted

	kinds: [dynamic; 8]Stop_Kind
	if t.is_lookup do append(&kinds, Stop_Kind.Started, Stop_Kind.Connected, Stop_Kind.Looked_Up, Stop_Kind.Ended)
	// Someone else began an incoming connection, so arriving comes first.
	else if f.is_inbound do append(&kinds, Stop_Kind.Connected, Stop_Kind.Started)
	else {
		append(&kinds, Stop_Kind.Started)
		if has_lookup(&t) do append(&kinds, Stop_Kind.Looked_Up)
		append(&kinds, Stop_Kind.Connected)
	}
	if !t.is_lookup {
		if t.privacy != .Unknown && (f.state != .Blocked || f.greeting || f.hello != nil) do append(&kinds, Stop_Kind.Secured)
		if f.state != .Blocked do append(&kinds, Stop_Kind.Talked)
		append(&kinds, Stop_Kind.Ended)
	}
	for k in kinds do t.shown += {k}

	stops := make([]Stop, len(kinds))
	for k, i in kinds {
		switch k {
		case .None:
		case .Started: stops[i] = stop_started(&t)
		case .Looked_Up: stops[i] = stop_looked_up(&t)
		case .Connected: stops[i] = stop_connected(&t)
		case .Secured: stops[i] = stop_secured(&t)
		case .Talked: stops[i] = stop_talked(&t)
		case .Ended: stops[i] = stop_ended(&t)
		}
		stop_finish(&t, &stops[i], k, app.id)
	}
	return {app, {strings.clone(site.id), strings.clone(site.name)}, t.host, stops, sentence_make(&t)}
}

@(private = "file")
is_silent :: proc(t: ^Telling) -> bool { return flow_bytes(t.f) == 0 && len(t.f.exchanges) == 0 }

@(private = "file")
has_lookup :: proc(t: ^Telling) -> bool { return t.f.lookup.asked_at > 0 || len(t.f.cnames) > 0 }

@(private = "file")
is_here :: proc(t: ^Telling) -> bool { return address_is_loopback(t.f.remote) }

// Nothing shows that it got there: only what moved on a connection tells.
@(private = "file")
is_attempt :: proc(t: ^Telling) -> bool {
	return !t.f.is_inbound && !t.is_lookup && (t.f.state == .Blocked || is_silent(t) && !t.f.is_uncounted && !t.f.greeting && !t.f.was_open)
}

@(private = "file")
add :: proc(list: ^[dynamic]Fact, label, value: string) { if value != "" do append(list, Fact{label, strings.clone(value)}) }

@(private = "file")
offset_text :: proc(t: ^Telling, m: Moment) -> string { return fmt.aprintf("+%s", words_short_duration(max(0, m - t.start))) }

@(private = "file")
stop_finish :: proc(t: ^Telling, stop: ^Stop, kind: Stop_Kind, app_id: string) {
	stop.kind = kind
	saw := make([dynamic]string, context.temp_allocator)
	for flag in t.f.flags {
		home := flag_home(flag)
		if home not_in t.shown do home = .Connected
		if home != kind || store_is_muted(t.store, flag, app_id) do continue
		stop.flags += {flag}
		if stop.tone != .Danger && is_worth_a_look(flag, t.f) do stop.tone = finding_severity(t.f, flag) == .Serious ? .Danger : .Attention
		for x in t.f.findings do if x.flag == flag && x.detail != "" do append(&saw, x.detail)
	}
	// The warning says it plainly. The exact finding is here for whoever wants to check it.
	if len(saw) == 0 do return
	details := make([dynamic]Fact, 0, len(stop.details) + 1)
	append(&details, ..stop.details)
	add(&details, "What Ice saw", strings.join(saw[:], "\n", context.temp_allocator))
	delete(stop.details)
	stop.details = details[:]
}

@(private = "file")
stop_started :: proc(t: ^Telling) -> (s: Stop) {
	p := t.f.program
	s.label = t.f.is_inbound ? "Answered" : "Started"
	if !t.f.is_inbound do s.time = t.f.was_open ? "Before Ice" : strings.clone(words_moment(t.start, t.now))
	s.headline = t.f.is_inbound ? fmt.aprintf("%s answered", t.app) : p.parent != "" ? fmt.aprintf("%s started %s", p.parent, t.app) : strings.clone(t.app)
	facts, details: [dynamic]Fact
	add(&facts, "Started by", p.parents)
	add(&facts, "Command", p.command)
	add(&facts, "Made by", words_maker(p))
	add(&facts, "Starts by itself", p.starts_by)
	add(&facts, "Downloaded", p.origin)
	add(&facts, "Loads extra code", strings.join(p.injected, ", ", context.temp_allocator))
	switch {
	case p.is_changed == .Yes: add(&facts, "While running", ODIN_OS == .Linux ? "Its file isn’t there any more" : "The code in memory no longer matches its signature")
	case p.is_debugged == .Yes: add(&facts, "While running", "A debugger is attached")
	}
	if p.acting.pid != 0 do add(&facts, "Helped by", p.acting.name)
	add(&facts, "Location", p.path)
	if p.path == "" do add(&facts, "Location", OS_NAME + " didn’t say which program this is")
	if p.pid > 0 do add(&details, "Process ID", fmt.tprintf("%d", p.pid))
	if p.file_name != t.app do add(&details, "Process name", p.file_name)
	add(&details, "Bundle ID", p.bundle_id)
	if p.signer.id != p.bundle_id do add(&details, ODIN_OS == .Linux ? "Package" : "Signing ID", p.signer.id)
	if p.changed_at > 0 do add(&details, "File changed", words_start(p.changed_at, t.now))
	add(&details, "SHA-256", p.sha256)
	add(&details, "CDHash", p.signer.hash)
	s.facts, s.details = facts[:], details[:]
	return
}

@(private = "file")
stop_looked_up :: proc(t: ^Telling) -> (s: Stop) {
	if t.is_lookup do return stop_answered(t)
	l := t.f.lookup
	s.label = "Looked up"
	facts: [dynamic]Fact
	if l.asked_at == 0 {
		// Only that it has another name is known, not who asked or when.
		s.headline = fmt.aprintf("%s goes by another name", t.host)
		add(&facts, "Really goes to", strings.join(t.f.cnames, ", then ", context.temp_allocator))
		s.facts = facts[:]
		return
	}
	s.time = t.is_fresh ? offset_text(t, l.answered_at) : fmt.aprintf("%s earlier", words_short_duration(t.f.started - l.asked_at))
	s.headline = l.addresses > 1 ? fmt.aprintf("%s is at %d addresses", t.host, l.addresses) : fmt.aprintf("%s is at %s", t.host, address_text(t.f.remote))
	asked := address_text(l.server)
	if owner := owner_of(l.server); owner.organization != "" do asked = fmt.tprintf("%s, %s", asked, owner.organization)
	add(&facts, "Asked", asked)
	add(&facts, "Answer", address_text(t.f.remote))
	add(&facts, "Really goes to", strings.join(t.f.cnames, ", then ", context.temp_allocator))
	if took := l.answered_at - l.asked_at; took > 0.0005 do add(&facts, "Took", words_duration(took))
	s.facts = facts[:]
	return
}

@(private = "file")
answers_of :: proc(q: ^Name_Question) -> []string {
	list := make([dynamic]string, context.temp_allocator)
	for a in q.answers do if a.kind == "A" || a.kind == "AAAA" do append(&list, a.value)
	return list[:]
}

@(private = "file")
question_name :: proc(t: ^Telling) -> string { return t.f.question.name != "" ? t.f.question.name : "a name" }

// The lookup itself, when it is a connection of its own.
@(private = "file")
stop_answered :: proc(t: ^Telling) -> (s: Stop) {
	q := t.f.question
	name := question_name(t)
	answers := answers_of(q)
	s.label = len(answers) == 0 ? "No answer" : "Answered"
	if len(answers) > 0 do s.time = offset_text(t, t.f.last_moved)
	s.headline = len(answers) == 0 ? fmt.aprintf("Asked where %s is", name) : len(answers) == 1 ? fmt.aprintf("%s is at %s", name, answers[0]) : fmt.aprintf("%s is at %d addresses", name, len(answers))
	facts, details: [dynamic]Fact
	if len(answers) > 0 {
		first := strings.join(answers[:min(4, len(answers))], ", ", context.temp_allocator)
		add(&facts, "Answer", len(answers) > 4 ? fmt.tprintf("%s and %d more", first, len(answers) - 4) : first)
	}
	chain := make([dynamic]string, context.temp_allocator)
	for a in q.answers do if a.kind == "CNAME" do append(&chain, a.value)
	add(&facts, "Really goes to", strings.join(chain[:], ", then ", context.temp_allocator))
	if took := t.f.last_moved - t.f.started; took > 0.0005 && len(answers) > 0 do add(&facts, "Took", words_duration(took))
	add(&details, "Record type", q.kind)
	if len(q.answers) > 0 do add(&details, "Good for", words_duration(f64(q.answers[0].ttl)))
	s.facts, s.details = facts[:], details[:]
	return
}

@(private = "file")
stop_connected :: proc(t: ^Telling) -> (s: Stop) {
	f := t.f
	s.label = f.is_inbound ? "Arrived" : t.is_lookup ? "Asked" : is_attempt(t) ? "Tried" : "Connected"
	if f.is_inbound do s.time = strings.clone(words_moment(t.start, t.now))
	else if f.started > t.start do s.time = offset_text(t, f.started)
	switch {
	case f.is_inbound: s.headline = fmt.aprintf("%s reached %s", address_text(f.remote), THIS_COMPUTER)
	case is_here(t): s.headline = fmt.aprintf("%s port %d on %s", is_attempt(t) ? "Tried to reach" : "Reached", f.remote_port, THIS_COMPUTER)
	case is_attempt(t): s.headline = fmt.aprintf("Tried to reach %s", t.host)
	case t.network == "": s.headline = fmt.aprintf("Reached %s", t.host)
	case f.host != "": s.headline = fmt.aprintf("Reached %s %s", t.host, words_placed(t.network))
	case: s.headline = fmt.aprintf("Reached an address %s", words_placed(t.network))
	}
	facts, details: [dynamic]Fact
	port := words_port(f.remote_port, f.transport)
	address := address_text(f.remote)
	add(&facts, "Address", port != "" ? fmt.tprintf("%s, port %d (%s)", address, f.remote_port, port) : fmt.tprintf("%s, port %d", address, f.remote_port))
	network := t.network == "" ? "An unknown network" : words_capital(t.network)
	if f.owner.asn != 0 do network = fmt.tprintf("%s, AS%d", network, f.owner.asn)
	add(&facts, "Network", network)
	add(&facts, "Registered in", country_name(f.owner.country))
	add(&facts, "Through", f.is_vpn && f.network != "" ? fmt.tprintf("Your VPN (%s)", f.network) : f.network)
	add(&details, "Protocol", f.transport == .TCP ? "TCP" : "UDP")
	if !address_is_none(f.local) && f.local_port != 0 do add(&details, "From", fmt.tprintf("%s, port %d", address_text(f.local), f.local_port))
	s.facts, s.details = facts[:], details[:]
	return
}

@(private = "file")
stop_secured :: proc(t: ^Telling) -> (s: Stop) {
	facts, details: [dynamic]Fact
	if t.f.secured_at > 0 do s.time = offset_text(t, t.f.secured_at)
	if t.privacy == .Open {
		s.label, s.headline, s.tone = "Not encrypted", "Nothing protects this connection", .Attention
		add(&facts, "Means", "Networks on the way can read what is sent")
	} else {
		s.label = "Secured"
		h := t.f.hello
		switch {
		case h != nil:
			s.headline = fmt.aprintf("Encrypted with %s", h.version != "" ? h.version : "TLS")
			add(&facts, "Asked for", h.name)
			languages := make([]string, len(h.protocols), context.temp_allocator)
			for p, i in h.protocols do languages[i] = words_language(p)
			add(&facts, "Speaks", strings.join(languages, " or ", context.temp_allocator))
			add(&facts, "Connects like", greeting_name(h.ja4))
			if c := h.certificate; c != nil {
				add(&facts, "Certificate", fmt.tprintf("%s, from %s", c.subject != "" ? c.subject : "Unnamed", c.issuer != "" ? c.issuer : "an unknown issuer"))
				if c.not_before > 0 && c.not_before < t.now do add(&facts, "Issued", fmt.tprintf("%s ago", words_count(int((t.now - c.not_before) / 86_400), "day")))
				add(&details, "Certificate SHA-256", c.sha256)
			}
			add(&details, "JA4", h.ja4)
			if h.ciphers > 0 do add(&details, "Ciphers offered", fmt.tprintf("%d", h.ciphers))
		case t.f.greeting:
			s.headline = "Encrypted with TLS"
			add(&facts, "Asked for", t.f.host)
		case:
			s.headline = "Encrypted"
			if !t.f.is_read do add(&facts, "Known from", "The port. Ice didn’t see the handshake")
		}
	}
	if !t.f.is_read do add(&facts, "Not read", t.f.unread)
	s.facts, s.details = facts[:], details[:]
	return
}

@(private = "file")
silence :: proc(t: ^Telling) -> string {
	return t.f.is_uncounted ? OS_NAME + " didn’t say how much was sent or received" : "Nothing was sent or received"
}

@(private = "file")
exchanged :: proc(t: ^Telling) -> string {
	out, inn := t.f.out, t.f.inn
	if t.f.is_uncounted {
		switch {
		case inn == 0: return fmt.aprintf("sent at least %s", words_bytes(out))
		case out == 0: return fmt.aprintf("received at least %s", words_bytes(inn))
		}
		return fmt.aprintf("sent at least %s and got at least %s back", words_bytes(out), words_bytes(inn))
	}
	switch {
	case inn == 0: return fmt.aprintf("sent %s and got nothing back", words_bytes(out))
	case out == 0: return fmt.aprintf("received %s", words_bytes(inn))
	}
	return fmt.aprintf("sent %s and got %s back", words_bytes(out), words_bytes(inn))
}

@(private = "file")
stop_talked :: proc(t: ^Telling) -> (s: Stop) {
	s.label = is_silent(t) && !t.f.is_uncounted ? "Silent" : "Talked"
	s.headline = is_silent(t) ? silence(t) : strings.clone(words_capital(exchanged(t)))
	return
}

@(private = "file")
stop_ended :: proc(t: ^Telling) -> (s: Stop) {
	f := t.f
	facts: [dynamic]Fact
	switch f.state {
	case .Blocked:
		if f.is_switched {
			s = {label = "Switched", time = offset_text(t, flow_end(f)), headline = "Ice switched this to HTTP/2"}
			add(&facts, "Because", "Ice can’t read HTTP/3, and you chose to read this")
			break
		}
		s = {label = "Blocked", time = offset_text(t, flow_end(f)), headline = f.blocked_by != "" ? "Ice blocked this" : "This was blocked", tone = .Danger}
		add(&facts, "Because of", f.blocked_by)
		add(&facts, "Got through", is_silent(t) ? "Nothing" : words_bytes(flow_bytes(f)))
	case .Active:
		open := t.now - t.start
		s = {label = "Open", time = fmt.aprintf("+%s", words_short_duration(open)), headline = fmt.aprintf("Still open after %s", words_duration(open))}
		if t.f.was_open do s.headline = fmt.aprintf("Still open, and at least %s old", words_duration(open))
		if quiet := t.now - f.last_moved; quiet > 10 && !is_silent(t) do add(&facts, "Last heard from", fmt.tprintf("%s ago", words_duration(quiet)))
	case .Closed:
		s = {label = "Closed", time = offset_text(t, flow_end(f)), headline = fmt.aprintf("Closed after %s", words_duration(flow_end(f) - t.start))}
		add(&facts, "At", words_moment(flow_end(f), t.now))
		if !is_silent(t) do add(&facts, "In total", fmt.tprintf("%s%s", f.is_uncounted ? "At least " : "", words_bytes(flow_bytes(f))))
	}
	s.facts = facts[:]
	return
}

@(private = "file")
sentence_make :: proc(t: ^Telling) -> []Phrase {
	out: [dynamic]Phrase
	say :: proc(out: ^[dynamic]Phrase, text: string, stop := Stop_Kind.None) { append(out, Phrase{strings.clone(text), stop}) }
	f := t.f

	if f.is_inbound {
		say(&out, address_text(f.remote), .Connected)
		say(&out, t.network == "" ? " reached " : fmt.tprintf(", on %s, reached ", t.network))
		say(&out, t.app, .Started)
		say(&out, " on " + THIS_COMPUTER)
	} else {
		parent := f.program.parent
		say(&out, parent != "" ? fmt.tprintf("%s started %s", parent, t.app) : t.app, .Started)
		say(&out, parent != "" ? ", which " : " ")
		reached := is_attempt(t) ? "tried to reach" : "reached"
		switch {
		case t.is_lookup:
			say(&out, "asked ")
			say(&out, f.remote_port == 5353 ? "nearby devices" : address_text(f.remote), .Connected)
			say(&out, " where ")
			say(&out, question_name(t), .Looked_Up)
			say(&out, " is")
		case f.state == .Blocked:
			say(&out, "tried to reach ")
			say(&out, t.host, .Connected)
		case has_lookup(t):
			say(&out, fmt.tprintf("looked up %s", t.host), .Looked_Up)
			say(&out, " and ")
			say(&out, t.network == "" ? fmt.tprintf("%s it", reached) : fmt.tprintf("%s it %s", reached, words_placed(t.network)), .Connected)
		case is_here(t): say(&out, fmt.tprintf("%s port %d on %s", reached, f.remote_port, THIS_COMPUTER), .Connected)
		case f.host != "":
			say(&out, t.network == "" ? fmt.tprintf("%s %s", reached, t.host) : fmt.tprintf("%s %s %s", reached, t.host, words_placed(t.network)), .Connected)
		case:
			say(&out, fmt.tprintf("%s %s", .Bare_Address in f.flags && !is_attempt(t) ? "went straight to" : reached, t.host), .Connected)
			if t.network != "" do say(&out, fmt.tprintf(", an address %s", words_placed(t.network)))
		}
	}

	if t.is_lookup && f.state != .Blocked && !f.is_inbound {
		answers := answers_of(f.question)
		say(&out, ". ")
		if len(answers) == 0 do say(&out, "No address came back", .Looked_Up)
		else {
			say(&out, len(answers) == 1 ? fmt.tprintf("The answer was %s", answers[0]) : fmt.tprintf("The answer was %d addresses", len(answers)), .Looked_Up)
			say(&out, ", ")
			say(&out, fmt.tprintf("after %s", words_duration(flow_end(f) - f.started)), .Ended)
		}
		say(&out, ".")
		return out[:]
	}
	if f.state == .Blocked {
		say(&out, ". ")
		say(&out, f.is_switched ? "Ice switched it to HTTP/2" : f.blocked_by != "" ? "Ice blocked it" : "It was blocked", .Ended)
		say(&out, f.is_switched ? ", which it can read." : is_silent(t) ? " before anything was sent." : ".")
		return out[:]
	}
	if is_silent(t) {
		say(&out, ". ")
		say(&out, silence(t), .Talked)
	} else {
		switch t.privacy {
		case .Encrypted:
			say(&out, ". Over ")
			say(&out, "an encrypted connection", .Secured)
			say(&out, " it ")
		case .Open:
			say(&out, ". ")
			say(&out, "Without encryption", .Secured)
			say(&out, ", it ")
		case .Unknown: say(&out, ". It ")
		}
		say(&out, exchanged(t), .Talked)
	}
	if f.state == .Active {
		say(&out, ", and ")
		say(&out, "it’s still open", .Ended)
	} else {
		say(&out, is_silent(t) ? ", and it " : ", then it ")
		say(&out, fmt.tprintf("closed after %s", words_duration(flow_end(f) - t.start)), .Ended)
	}
	say(&out, ".")
	return out[:]
}
