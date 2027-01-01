package ice

import "core:encoding/base64"
import "core:fmt"
import "core:slice"
import "core:strings"

// The record as it is, for scripts: raw connections, hourly totals, and comparing one moment with another. The names of the
// fields are those of the Swift version, so that a script works with both.

@(private = "file")
Reading :: struct { db: ^Database, is_json: bool, out: strings.Builder }

@(private = "file")
reading_open :: proc(o: ^Command_Options, path: string) -> (r: Reading, refusal: Refusal) {
	err: Database_Error
	problem: string
	r.db, err, problem = database_open(path, true)
	if err != .None do return r, No_Answer(problem)
	r.out = strings.builder_make(context.temp_allocator)
	r.is_json = "json" in o.given
	return
}

// Names come from strangers, and a terminal obeys some of what they can contain.
@(private = "file")
put :: proc(r: ^Reading, format: string, args: ..any) { fmt.sbprintln(&r.out, visible(fmt.tprintf(format, ..args), max(int), keeps_lines = true)) }

@(private = "file")
done :: proc(r: ^Reading, j: Json = nil) -> (text: string, refusal: Refusal) {
	if r.db.err != .None {
		_, problem := database_take_error(r.db)
		return "", No_Answer(problem)
	}
	if r.is_json do return strings.concatenate({json_page(sorted_json(j)), "\n"}, context.temp_allocator), nil
	return strings.to_string(r.out), nil
}

@(private = "file")
sorted_json :: proc(j: Json) -> Json {
	#partial switch v in j {
	case []Json_Field:
		for &f in v do f.value = sorted_json(f.value)
		slice.sort_by(v, proc(a, b: Json_Field) -> bool { return a.name < b.name })
	case []Json: for &item in v do item = sorted_json(item)
	}
	return j
}

@(private = "file")
began :: proc(db: ^Database, from, to: Moment, search := "", limit := 0) -> []^Flow {
	flows, _ := database_flows(db, {from = from, to = to, search = search, limit = limit, began_there = true})
	return flows[:]
}

@(private = "file")
bytes_text :: proc(bytes: u64) -> string {
	v := f64(bytes)
	switch {
	case v >= 1 << 30: return fmt.tprintf("%.1f GB", v / (1 << 30))
	case v >= 1 << 20: return fmt.tprintf("%.1f MB", v / (1 << 20))
	case v >= 1 << 10: return fmt.tprintf("%.1f KB", v / (1 << 10))
	}
	return fmt.tprintf("%d B", bytes)
}

@(private = "file")
shown_as :: proc(p: ^Program) -> string { return p.acting.name != "" && p.acting.name != p.name ? fmt.tprintf("%s (via %s)", p.name, p.acting.name) : p.name }

records_flows :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	now := now_moment()
	from := command_moment(o, "since", "24h", now) or_return
	limit := command_whole(o, "limit", 50) or_return
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	flows := began(r.db, from, now, o.given["search"], limit)
	if r.is_json do return done(&r, flows_json(r.db, flows, "contents" in o.given))
	put(&r, "TIME      DIR  IFACE  APP                       DESTINATION                          PROTO   OUT       IN        STATE")
	for f in flows {
		put(&r, "%s  %s  %s  %s  %s  %s  %s  %s  %s", words_clock(f.started), f.is_inbound ? "IN " : "OUT", command_pad(f.network == "" ? "-" : f.network, 5), command_pad(shown_as(f.program), 24),
			command_pad(fmt.tprintf("%s:%d", flow_place(f), f.remote_port), 35), command_pad(flow_protocol(f), 6), command_pad(bytes_text(f.out), 8), command_pad(bytes_text(f.inn), 8), flow_state_word(f))
	}
	put(&r, "\n%s", words_count(len(flows), "connection"))
	return done(&r)
}

records_top :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	now := now_moment()
	from := command_moment(o, "since", "24h", now) or_return
	limit := command_whole(o, "limit", 15) or_return
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	Entry :: struct { app: string, flows: int, out, inn: u64 }
	entries := make([dynamic]Entry, context.temp_allocator)
	at := make(map[string]int, context.temp_allocator)
	for f in began(r.db, from, now) {
		i, is_known := at[f.program.name]
		if !is_known { i = len(entries); at[f.program.name] = i; append(&entries, Entry{app = f.program.name}) }
		entries[i].flows += 1
		entries[i].out += f.out
		entries[i].inn += f.inn
	}
	slice.sort_by(entries[:], proc(a, b: Entry) -> bool { return a.out + a.inn != b.out + b.inn ? a.out + a.inn > b.out + b.inn : a.app < b.app })
	most := entries[:min(limit, len(entries))]
	if r.is_json {
		list := make([]Json, len(most), context.temp_allocator)
		for e, i in most do list[i] = json_of({"app", e.app}, {"flows", i64(e.flows)}, {"bytesOut", json_amount(e.out)}, {"bytesIn", json_amount(e.inn)})
		return done(&r, list)
	}
	put(&r, "APP                         FLOWS   SENT       RECEIVED   TOTAL")
	for e in most do put(&r, "%s  %s  %s  %s  %s", command_pad(e.app, 26), command_pad(fmt.tprint(e.flows), 6), command_pad(bytes_text(e.out), 9), command_pad(bytes_text(e.inn), 9), bytes_text(e.out + e.inn))
	return done(&r)
}

@(private = "file")
SEVERITY := [Severity]string{.Note = "info", .Warning = "warning", .Serious = "critical"}

records_alerts :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	now := now_moment()
	from := command_moment(o, "since", "24h", now) or_return
	limit := command_whole(o, "limit", 50) or_return
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	flagged := make([dynamic]^Flow, context.temp_allocator)
	for f in began(r.db, from, now) {
		is_wanted := f.flags != {}
		if "critical" in o.given {
			is_wanted = false
			for flag in f.flags do is_wanted |= finding_severity(f, flag) == .Serious
		}
		if is_wanted && len(flagged) < limit do append(&flagged, f)
	}
	if r.is_json do return done(&r, flows_json(r.db, flagged[:], "contents" in o.given))
	for f in flagged {
		flags := make([dynamic]string, context.temp_allocator)
		for flag in f.flags {
			title := words_reason(flag)
			for x in f.findings do if x.flag == flag && x.title != "" do title = x.title
			append(&flags, fmt.tprintf("%s (%s)", title, SEVERITY[finding_severity(f, flag)]))
		}
		put(&r, "%s to %s:%d: %s", shown_as(f.program), flow_place(f), f.remote_port, strings.join(flags[:], ", ", context.temp_allocator))
	}
	put(&r, "\n%s with something to look at", words_count(len(flagged), "connection"))
	return done(&r)
}

records_rollups :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	days := command_whole(o, "days", 7) or_return
	limit := command_whole(o, "limit", 50) or_return
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	rows := database_hours(r.db, now_moment() - f64(days) * 86_400, limit)
	if r.is_json {
		list := make([]Json, len(rows), context.temp_allocator)
		for t, i in rows do list[i] = json_of(
			{"hourBucket", i64(t.first)}, {"appKey", t.app_key}, {"app", json_of({"id", t.app.id}, {"name", t.app.name}, {"path", t.path}, {"isSystem", t.app.is_system})}, {"destination", t.destination},
			{"site", json_of({"id", t.site.id}, {"name", t.site.name})}, {"countryCode", t.country}, {"bytesOut", json_amount(t.out)}, {"bytesIn", json_amount(t.inn)}, {"flowCount", i64(t.connections)}, {"blockedCount", i64(t.blocked)},
		)
		return done(&r, list)
	}
	put(&r, "HOUR         APP                   DESTINATION                       CC  FLOWS  TOTAL")
	for t in rows {
		at := local_time(t.first)
		put(&r, "%02d-%02d %02d:00  %s  %s  %s  %s  %s", at.tm_mon + 1, at.tm_mday, at.tm_hour, command_pad(t.app.name, 20), command_pad(t.destination, 32), command_pad(t.country, 2), command_pad(fmt.tprint(t.connections), 5), bytes_text(t.out + t.inn))
	}
	return done(&r)
}

records_snapshots :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	if o.words[0] != "list" do return "", Unclear(fmt.tprintf("“%s” has to be: list.", o.words[0]))
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	all := database_snapshots(r.db)
	if r.is_json {
		list := make([]Json, len(all), context.temp_allocator)
		for s, i in all {
			hashes, by_app := json_object(), json_object()
			for file in s.files do json_put(&hashes, file.path, file.sha256)
			for app in s.apps {
				places := make([dynamic]string, context.temp_allocator)
				for pair in s.pairs do if len(pair) > len(app) && pair[len(app)] == '|' && strings.has_prefix(pair, app) do append(&places, pair[len(app) + 1:])
				json_put(&by_app, app, all_of(places[:]))
			}
			list[i] = json_of(
				{"name", s.name}, {"createdAt", words_iso(s.at, true)}, {"knownAppKeys", all_of(s.apps)}, {"knownGlobalDestinations", all_of(s.places)}, {"knownDestinationsByApp", by_app[:]},
				{"knownBinaryHashes", hashes[:]}, {"knownLaunchAgents", all_of(s.starters)}, {"baselineFlowCount", i64(s.connections)},
			)
		}
		return done(&r, list)
	}
	if len(all) == 0 {
		put(&r, "There are no snapshots.")
		return done(&r)
	}
	put(&r, "NAME                  CREATED                    APPS   DESTS  HASHES")
	for s in all do put(&r, "%s  %s  %s  %s  %d", command_pad(s.name, 20), command_pad(words_iso(s.at, true), 25), command_pad(fmt.tprint(len(s.apps)), 5), command_pad(fmt.tprint(len(s.places)), 5), len(s.files))
	return done(&r)
}

@(private = "file")
all_of :: proc(texts: []string) -> Json {
	list := json_texts(texts)
	return list == nil ? json_list() : list
}

records_diff :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	now := now_moment()
	since, has_since := o.given["since"]
	if has_since && len(o.words) > 0 do return "", Unclear("Compare with a snapshot or with --since, not with both.")
	if !has_since && len(o.words) == 0 do return "", Unclear("What to compare with is missing: the name of a snapshot, or --since.")
	cutoff := command_moment(o, "since", "24h", now) or_return
	start := command_moment(o, "baseline", "24h", cutoff) or_return
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	snapshot: Snapshot
	if has_since {
		snapshot = snapshot_make(fmt.tprintf("window-%s", since), began(r.db, start, cutoff), cutoff)
	} else {
		is_there := false
		for s in database_snapshots(r.db) do if s.name == o.words[0] && !is_there do snapshot, is_there = s, true
		if !is_there do return "", No_Answer(fmt.tprintf("There is no snapshot “%s”.", o.words[0]))
	}
	d := snapshot_compare(snapshot, began(r.db, snapshot.at, now))
	if r.is_json do return done(&r, difference_json(d, now))

	put(&r, "Compared with “%s”: %s, %s sent, %s received", d.snapshot.name, words_count(d.connections, "connection"), bytes_text(d.out), bytes_text(d.inn))
	// It says how many there are when not all of them are shown.
	head :: proc(r: ^Reading, title: string, n: int) { put(r, "\n%s: %s", title, n == 0 ? "none" : fmt.tprint(n)) }
	rest :: proc(r: ^Reading, n, most: int) { if n > most do put(r, "  and %d more, all of them with --json", n - most) }
	head(&r, "Programs whose file changed", len(d.files))
	for x in d.files do put(&r, "  %s (%s), from %s to %s", x.program.name, x.program.path, words_first(x.before, 12), words_first(x.program.sha256, 12))
	head(&r, "New programs", len(d.programs))
	for x in d.programs[:min(20, len(d.programs))] {
		put(&r, "  %s (%s), %s, %s sent, to %s", x.program.name, SIGNERS[x.program.signer.kind].label, words_count(x.connections, "connection"), bytes_text(x.out), strings.join(x.places[:min(3, len(x.places))], ", ", context.temp_allocator))
	}
	rest(&r, len(d.programs), 20)
	head(&r, "New programs that start by themselves", len(d.starters))
	for x in d.starters do put(&r, "  %s", x)
	head(&r, "New places", len(d.places))
	for x in d.places[:min(25, len(d.places))] {
		owner := x.flow.owner
		who := owner.organization == "" ? owner.country : owner.country == "" ? owner.organization : fmt.tprintf("%s, %s", owner.organization, owner.country)
		put(&r, "  %s to %s%s, %s, %s sent%s", x.flow.program.name, x.place, who == "" ? "" : fmt.tprintf(" (%s)", who), words_count(x.connections, "connection"), bytes_text(x.out), x.is_new_to_all ? "" : ", new only for this app")
	}
	rest(&r, len(d.places), 25)
	head(&r, "To look at", len(d.warnings))
	for x in d.warnings[:min(20, len(d.warnings))] do put(&r, "  %s to %s: %s. %s", x.flow.program.name, flow_place(x.flow), x.finding.title, x.finding.detail)
	rest(&r, len(d.warnings), 20)
	return done(&r)
}

@(private = "file")
words_first :: proc(s: string, n: int) -> string { return s[:min(n, len(s))] }

@(private = "file")
SIGNERS := [Signer_Kind]struct { code, label: string } {
	.Unknown   = {"unknown", "Unknown"},
	.System    = {"apple", ODIN_OS == .Darwin ? "Apple Signed" : "Part of " + OS_NAME},
	.Developer = {"developerID", ODIN_OS == .Darwin ? "Developer ID" : "Signed"},
	.Ad_Hoc    = {"adHoc", "Ad-Hoc Signed"},
	.Nobody    = {"unsigned", "Unsigned"},
}

records_pins :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	r := reading_open(o, path) or_return
	defer database_close(r.db)
	folder := path[:strings.last_index_any(path, ODIN_OS == .Windows ? "/\\" : "/") + 1]
	p, _ := preferences_read(folder)
	slice.sort_by(p.pins, proc(a, b: Pin) -> bool { return strings.to_lower(a.name, context.temp_allocator) < strings.to_lower(b.name, context.temp_allocator) })
	if r.is_json {
		list := make([]Json, len(p.pins), context.temp_allocator)
		for x, i in p.pins do list[i] = json_of({"executablePath", x.path}, {"displayName", x.name}, {"pinnedSHA256", x.sha256}, {"pinnedAt", words_iso(x.at, true)}, {"notes", x.notes})
		return done(&r, list)
	}
	if len(p.pins) == 0 {
		put(&r, "No file is watched for changes.")
		return done(&r)
	}
	put(&r, "NAME                  SHA-256 (PREFIX)    PATH")
	for x in p.pins do put(&r, "%s  %s  %s", command_pad(x.name, 20), command_pad(words_first(x.sha256, 16), 18), x.path)
	return done(&r)
}

records_asn :: proc(o: ^Command_Options, path: string) -> (text: string, refusal: Refusal) {
	a := ask_address(o.words[0]) or_return
	if "json" in o.given {
		found := json_of({"organization", a.network}, {"asn", a.owner.asn == 0 ? nil : Json(asn_text(a.owner))}, {"countryCode", a.owner.country == "" ? nil : Json(a.owner.country)}, {"category", a.kind == "" ? nil : Json(a.kind)})
		return strings.concatenate({json_page(sorted_json(found)), "\n"}, context.temp_allocator), nil
	}
	parts := make([dynamic]string, context.temp_allocator)
	for part in ([?]string{a.network, asn_text(a.owner), a.owner.country, a.kind}) do if part != "" do append(&parts, part)
	return strings.concatenate({visible(fmt.tprintf("%s: %s", a.address, strings.join(parts[:], ", ", context.temp_allocator)), max(int)), "\n"}, context.temp_allocator), nil
}

// ── Whole connections ──

@(private = "file")
FLAG_KIND := [Flag]string {
	.Odd_Place = "suspiciousExecutionPath", .On_Schedule = "beaconing", .Sent_More = "highUploadRatio", .Not_Encrypted = "cleartextHTTP", .Bare_Address = "rawIPWithoutDNS",
	.Unusual_Port = "unusualPort", .Unsigned = "unsignedBinary", .Ad_Hoc = "adHocSigned", .First_Time = "firstTimeDomain", .Tracker = "knownTracker", .Harmful = "knownMalicious",
	.Rule_Matched = "firewallRuleMatch", .Secret_Sent = "sensitiveDataLeak", .Private_Lookups = "encryptedDNSBypass", .Lookup_Tunnel = "dnsTunneling", .Odd_Name = "suspiciousDGA",
	.File_Changed = "binaryTampered", .Odd_Greeting = "suspiciousJA4", .Odd_Certificate = "suspiciousCertificate", .Downloaded = "quarantinedBinary", .Just_Made = "freshlyDroppedBinary",
	.Hidden_Name = "cnameCloaking", .Around_VPN = "vpnBypassLeak", .Injected = "runtimeInjection",
}

@(private = "file")
some :: proc(s: string) -> Json { return s == "" ? nil : Json(s) }
@(private = "file")
when_known :: proc(m: Moment) -> Json { return m == 0 ? nil : Json(words_iso(m, true)) }
@(private = "file")
certainly :: proc(c: Certainty) -> Json { return c == .Unknown ? nil : Json(c == .Yes) }
@(private = "file")
nothing :: proc() -> Json { return json_of() }
@(private = "file")
encoded :: proc(bytes: []u8) -> Json { return base64.encode(bytes, allocator = context.temp_allocator) }

flows_json :: proc(db: ^Database, flows: []^Flow, with_contents: bool) -> Json {
	list := make([]Json, len(flows), context.temp_allocator)
	for f, i in flows {
		if with_contents do f.exchanges, f.chunks = database_contents(db, f.id, context.temp_allocator)
		list[i] = whole_flow(f)
	}
	return list
}

// Everything about it, for other programs. It lives in the temporary allocator.
whole_flow :: proc(f: ^Flow) -> Json {
	list :: proc(of: []$T, one: proc(x: ^T) -> Json) -> Json {
		items := make([]Json, len(of), context.temp_allocator)
		for &item, i in items do item = one(&of[i])
		return items
	}
	headers :: proc(h: []Header) -> Json { return list(h, proc(h: ^Header) -> Json { return json_of({"name", h.name}, {"value", h.value}) }) }

	p := f.program
	acts := p.acting.pid != 0
	process := json_of(
		{"pid", i64(p.pid)}, {"name", p.file_name}, {"executablePath", p.path}, {"bundleIdentifier", some(p.bundle_id)}, {"bundleName", some(p.name)},
		{"arguments", all_of(strings.fields(p.command, context.temp_allocator))}, {"userID", i64(p.user)},
		{"codeSigning", json_of({"status", SIGNERS[p.signer.kind].code}, {"teamID", some(p.signer.team)}, {"signingIdentifier", some(p.signer.id)}, {"cdHash", some(p.signer.hash)})},
		{"ancestry", list(p.ancestry, proc(a: ^Ancestor) -> Json { return json_of({"pid", i64(a.pid)}, {"name", a.name}, {"executablePath", a.path}) })},
		{"binarySHA256", some(p.sha256)}, {"launchPersistence", some(p.starts_by)}, {"actingProcessPID", acts ? Json(i64(p.acting.pid)) : nil}, {"actingProcessName", acts ? some(p.acting.name) : nil},
		{"actingExecutablePath", acts ? some(p.acting.path) : nil}, {"binaryModifiedAt", when_known(p.changed_at)}, {"quarantineInfo", some(p.origin)},
		{"runtimeCodeSigningValid", p.is_changed == .Unknown ? nil : Json(p.is_changed == .No)}, {"isDebugged", certainly(p.is_debugged)}, {"injectedLibraries", json_texts(p.injected)},
	)
	tls, dns, activity: Json
	if h := f.hello; h != nil {
		certificate: Json
		if c := h.certificate; c != nil do certificate = json_of({"subjectCommonName", some(c.subject)}, {"issuerCommonName", some(c.issuer)}, {"organization", some(c.organization)}, {"sha256Fingerprint", c.sha256}, {"notBefore", when_known(c.not_before)}, {"notAfter", when_known(c.not_after)}, {"isSelfSigned", c.is_self_signed}, {"isExpired", c.is_expired})
		tls = json_of({"sni", some(h.name)}, {"alpnProtocols", all_of(h.protocols)}, {"tlsVersion", h.version}, {"cipherSuiteCount", i64(h.ciphers)}, {"ja4Fingerprint", some(h.ja4)}, {"upstreamCert", certificate})
	}
	if q := f.question; q != nil do dns = json_of(
		{"transactionID", i64(q.id)}, {"isResponse", q.is_response}, {"queryName", q.name}, {"queryType", q.kind},
		{"answers", list(q.answers, proc(a: ^Name_Answer) -> Json { return json_of({"name", a.name}, {"type", a.kind}, {"value", a.value}, {"ttl", i64(a.ttl)}) })},
	)
	if len(f.activity.samples) > 0 do activity = json_of(
		{"samples", list(f.activity.samples[:], proc(s: ^Sample) -> Json { return json_of({"t", f64(s.offset)}, {"o", json_amount(s.out)}, {"i", json_amount(s.inn)}) })},
		{"securedAt", f.secured_at == 0 ? nil : Json(f.secured_at - f.started)}, {"step", f64(f.activity.step)},
	)
	transport := json_object()
	json_put(&transport, f.transport == .UDP ? "udp" : "tcp", nothing())
	return json_of(
		{"id", flow_id_text(f.id)}, {"startedAt", when_known(f.started)}, {"lastActivityAt", when_known(f.last_moved)}, {"endedAt", when_known(f.ended)},
		{"direction", f.is_inbound ? "inbound" : "outbound"}, {"transportProtocol", transport[:]}, {"localHost", address_text(f.local)}, {"localPort", i64(f.local_port)},
		{"remoteHost", address_text(f.remote)}, {"remotePort", i64(f.remote_port)}, {"resolvedDomain", some(f.host)}, {"process", process}, {"bytesOut", json_amount(f.out)}, {"bytesIn", json_amount(f.inn)},
		{"state", f.state == .Active ? "active" : f.state == .Blocked ? "blocked" : "closed"}, {"tlsInfo", tls}, {"dnsInfo", dns},
		{"httpExchanges", list(f.exchanges[:], proc(x: ^Exchange) -> Json {
			return json_of(
				{"timestamp", when_known(x.at)}, {"method", x.method}, {"path", x.path}, {"host", some(x.host)}, {"httpVersion", x.version}, {"requestHeaders", headers(x.request_headers)}, {"requestBody", encoded(x.request_body)},
				{"requestBodyTotalBytes", i64(x.request_size)}, {"statusCode", x.status == 0 ? nil : Json(i64(x.status))}, {"statusReason", some(x.reason)}, {"responseHeaders", headers(x.answer_headers)}, {"responseBody", encoded(x.answer_body)},
				{"responseBodyTotalBytes", i64(x.answer_size)}, {"isDecrypted", x.is_decrypted}, {"durationMs", x.took == 0 ? nil : Json(x.took * 1_000)},
				{"webSocketFrames", list(x.frames, proc(w: ^Web_Frame) -> Json {
					return json_of({"timestamp", when_known(w.at)}, {"isOutbound", w.is_outbound}, {"opcode", w.kind}, {"payloadPreview", w.preview}, {"payloadSize", i64(w.size)})
				})},
			)
		})},
		{"payloadChunks", list(f.chunks[:], proc(c: ^Chunk) -> Json { return json_of({"timestamp", when_known(c.at)}, {"isOutbound", c.is_outbound}, {"data", encoded(c.bytes)}, {"isDecrypted", c.is_decrypted}) })},
		{"isDeepInspected", f.is_read},
		{"anomalies", list(f.findings[:], proc(x: ^Finding) -> Json { return json_of({"kind", FLAG_KIND[x.flag]}, {"severity", i64(x.severity) + 1}, {"title", x.title}, {"detail", x.detail}) })},
		{"blockedByRuleName", some(f.blocked_by)},
		{"ipIntelligence", f.owner.organization == "" ? nil : json_of({"organization", f.owner.organization}, {"asn", some(asn_text(f.owner))}, {"countryCode", some(f.owner.country)}, {"category", some(network_kind(f.remote))})},
		{"dnsCnameChain", json_texts(f.cnames)}, {"interfaceName", some(f.network)}, {"isVPNInterface", f.network == "" ? nil : Json(f.is_vpn)}, {"activity", activity}, {"isUncounted", f.is_uncounted ? Json(true) : nil},
	)
}

@(private = "file")
difference_json :: proc(d: Snapshot_Difference, now: Moment) -> Json {
	context.allocator = context.temp_allocator
	files, programs, places, warnings := make([]Json, len(d.files)), make([]Json, len(d.programs)), make([]Json, len(d.places)), make([]Json, len(d.warnings))
	for x, i in d.files do files[i] = json_of({"displayName", x.program.name}, {"executablePath", x.program.path}, {"previousSHA256", x.before}, {"currentSHA256", x.program.sha256})
	for x, i in d.programs do programs[i] = json_of(
		{"appKey", program_app_key(x.program)}, {"displayName", x.program.name}, {"executablePath", x.program.path}, {"codeSigningStatus", SIGNERS[x.program.signer.kind].code}, {"binarySHA256", some(x.program.sha256)},
		{"launchPersistence", some(x.program.starts_by)}, {"ancestrySummary", x.program.parents}, {"flowCount", i64(x.connections)}, {"bytesOut", json_amount(x.out)}, {"bytesIn", json_amount(x.inn)}, {"destinations", all_of(x.places)},
	)
	for x, i in d.places do places[i] = json_of(
		{"appDisplayName", x.flow.program.name}, {"destination", x.place}, {"remoteIP", address_text(x.flow.remote)}, {"asn", some(asn_text(x.flow.owner))}, {"organization", some(x.flow.owner.organization)},
		{"countryCode", some(x.flow.owner.country)}, {"isGloballyNew", x.is_new_to_all}, {"flowCount", i64(x.connections)}, {"bytesOut", json_amount(x.out)}, {"bytesIn", json_amount(x.inn)},
	)
	for x, i in d.warnings do warnings[i] = json_of({"appDisplayName", x.flow.program.name}, {"destination", flow_place(x.flow)}, {"title", x.finding.title}, {"detail", x.finding.detail}, {"severity", i64(x.finding.severity) + 1})
	return json_of(
		{"snapshotName", d.snapshot.name}, {"baselineCreatedAt", words_iso(d.snapshot.at, true)}, {"comparedAt", words_iso(now, true)}, {"analyzedFlowCount", i64(d.connections)}, {"newBinaries", programs}, {"modifiedBinaries", files},
		{"newDestinations", places}, {"newPersistenceAgents", all_of(d.starters)}, {"newCriticalAlerts", warnings}, {"totalBytesOut", json_amount(d.out)}, {"totalBytesIn", json_amount(d.inn)},
	)
}
