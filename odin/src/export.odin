package ice

import "core:encoding/base64"
import "core:fmt"
import "core:math"
import "core:slice"
import "core:strings"
import "core:time"
import "core:unicode/utf8"

// What a reader takes out of Ice: files for other programs, and a report for people. They hold what was said as it was said,
// passwords too. Only how a program was started has had its secrets taken out, long before it gets here.
//
// All of these give back one text that belongs to the caller. None of them reads anything but what it is given.

// ── Writing JSON ──

// Indented, with a value after each name. Names are written in the order they are given.
Json_Writer :: struct {
	text:         strings.Builder,
	depth:        int,
	has_before:   bool, // something on this level, so a comma comes first
	is_after_name: bool,
}

@(private = "file")
json_next :: proc(w: ^Json_Writer) {
	if w.is_after_name {
		w.is_after_name = false
		return
	}
	if w.has_before do strings.write_byte(&w.text, ',')
	if w.depth > 0 do strings.write_byte(&w.text, '\n')
	for _ in 0 ..< w.depth do strings.write_string(&w.text, "  ")
}

json_begin :: proc(w: ^Json_Writer, bracket: u8, name := "") {
	if name != "" do json_name(w, name)
	json_next(w)
	strings.write_byte(&w.text, bracket)
	w.depth += 1
	w.has_before = false
}

json_end :: proc(w: ^Json_Writer, bracket: u8) {
	w.depth -= 1
	if w.has_before {
		strings.write_byte(&w.text, '\n')
		for _ in 0 ..< w.depth do strings.write_string(&w.text, "  ")
	}
	strings.write_byte(&w.text, bracket)
	w.has_before = true
}

@(private = "file")
json_name :: proc(w: ^Json_Writer, name: string) {
	json_write(w, name)
	strings.write_string(&w.text, ": ")
	w.is_after_name = true
}

// Letters, a number, or whether it is so. Without a name inside a list.
json_write :: proc(w: ^Json_Writer, value: $T, name := "") {
	if name != "" do json_name(w, name)
	json_next(w)
	w.has_before = true
	when T == string {
		strings.write_byte(&w.text, '"')
		for r in value do switch r { // what isn't a letter comes out as the mark for that
		case '"': strings.write_string(&w.text, `\"`)
		case '\\': strings.write_string(&w.text, `\\`)
		case '\n': strings.write_string(&w.text, `\n`)
		case '\r': strings.write_string(&w.text, `\r`)
		case '\t': strings.write_string(&w.text, `\t`)
		case 0 ..< 0x20, 0x7f, 0x2028, 0x2029: fmt.sbprintf(&w.text, `\u%04x`, u32(r))
		case: strings.write_rune(&w.text, r)
		}
		strings.write_byte(&w.text, '"')
	} else {
		fmt.sbprint(&w.text, value)
	}
}

@(private = "file")
json_put_some :: proc(w: ^Json_Writer, value, name: string) { if value != "" do json_write(w, value, name) }

@(private = "file")
json_put_bytes :: proc(w: ^Json_Writer, bytes: []u8, name: string) {
	text, _ := base64.encode(bytes, allocator = context.temp_allocator)
	json_write(w, text, name)
}

@(private = "file")
json_put_headers :: proc(w: ^Json_Writer, headers: []Header, name: string) {
	json_begin(w, '[', name)
	for h in headers {
		json_begin(w, '{')
		json_write(w, h.name, "name")
		json_write(w, h.value, "value")
		json_end(w, '}')
	}
	json_end(w, ']')
}

// "2026-12-31T17:05:09Z", in the temporary allocator.
moment_text :: proc(m: Moment, has_millis := false) -> string {
	// No further than a clock that counts nanoseconds goes. Nothing else was ever meant.
	millis := math.is_nan(m) ? 0 : i64(clamp(m, 0, 9_000_000_000) * 1_000)
	t := time.unix(millis / 1_000, 0)
	year, month, day := time.date(t)
	hour, minute, second := time.clock(t)
	text := fmt.tprintf("%04d-%02d-%02dT%02d:%02d:%02d", year, int(month), day, hour, minute, second)
	return has_millis ? fmt.tprintf("%s.%03dZ", text, millis % 1_000) : fmt.tprintf("%sZ", text)
}

// ── Requests ──

// HAR 1.2, which browsers and other tools for looking at traffic can open.
export_har :: proc(exchanges: []Exchange, version: string, allocator := context.allocator) -> string {
	w := Json_Writer{text = strings.builder_make(allocator)}
	json_begin(&w, '{')
	json_begin(&w, '{', "log")
	json_write(&w, "1.2", "version")
	json_begin(&w, '{', "creator")
	json_write(&w, "Ice Network Observability", "name")
	json_write(&w, version, "version")
	json_end(&w, '}')
	json_begin(&w, '[', "entries")
	for &e in exchanges do har_entry(&w, &e)
	json_end(&w, ']')
	json_end(&w, '}')
	json_end(&w, '}')
	return strings.to_string(w.text)
}

@(private = "file")
har_entry :: proc(w: ^Json_Writer, e: ^Exchange) {
	put_body :: proc(w: ^Json_Writer, headers: []Header, body: []u8, size: int, name: string, is_answer: bool) {
		type := http_header(headers, "content-type")
		json_begin(w, '{', name)
		if is_answer do json_write(w, size, "size")
		json_write(w, type == "" ? "application/octet-stream" : type, "mimeType")
		if len(body) > 0 {
			is_text := utf8.valid_string(string(body))
			if is_text do json_write(w, string(body), "text")
			else do json_put_bytes(w, body, "text")
			if !is_text do json_write(w, "base64", is_answer ? "encoding" : "comment")
			// A packed body is longer once it's open, so this one is surely not whole.
			if is_text && len(body) < size do json_write(w, fmt.tprintf("Only the first %s were kept", words_bytes(u64(len(body)))), "comment")
		}
		json_end(w, '}')
	}
	took := e.took * 1_000
	json_begin(w, '{')
	json_write(w, moment_text(e.at, true), "startedDateTime")
	json_write(w, took, "time")

	json_begin(w, '{', "request")
	json_write(w, e.method, "method")
	json_write(w, exchange_address(e), "url")
	json_write(w, e.version, "httpVersion")
	json_begin(w, '[', "cookies")
	json_end(w, ']')
	json_put_headers(w, e.request_headers, "headers")
	json_begin(w, '[', "queryString")
	if at := strings.index_byte(e.path, '?'); at >= 0 {
		rest := e.path[at + 1:]
		if end := strings.index_byte(rest, '#'); end >= 0 do rest = rest[:end]
		for pair in strings.split_iterator(&rest, "&") {
			middle := strings.index_byte(pair, '=')
			json_begin(w, '{')
			json_write(w, percent_decoded(middle < 0 ? pair : pair[:middle], false), "name")
			json_write(w, middle < 0 ? "" : percent_decoded(pair[middle + 1:], false), "value")
			json_end(w, '}')
		}
	}
	json_end(w, ']')
	if len(e.request_body) > 0 do put_body(w, e.request_headers, e.request_body, e.request_size, "postData", false)
	json_write(w, -1, "headersSize")
	json_write(w, e.request_size, "bodySize")
	json_end(w, '}')

	json_begin(w, '{', "response")
	json_write(w, e.status, "status")
	json_write(w, e.reason, "statusText")
	json_write(w, e.version, "httpVersion")
	json_begin(w, '[', "cookies")
	json_end(w, ']')
	json_put_headers(w, e.answer_headers, "headers")
	put_body(w, e.answer_headers, e.answer_body, e.answer_size, "content", true)
	json_write(w, "", "redirectURL")
	json_write(w, -1, "headersSize")
	json_write(w, e.answer_size, "bodySize")
	json_end(w, '}')

	json_begin(w, '{', "cache")
	json_end(w, '}')
	json_begin(w, '{', "timings")
	json_write(w, 0, "send")
	json_write(w, took, "wait")
	json_write(w, 0, "receive")
	json_end(w, '}')
	json_end(w, '}')
}

// The same request again, to be pasted into a terminal. Everything in it comes from strangers, so all of it is quoted.
exchange_curl :: proc(e: ^Exchange, allocator := context.allocator) -> string {
	quoted :: proc(b: ^strings.Builder, text: string) {
		rest := text
		is_first := true
		for part in strings.split_iterator(&rest, "'") {
			if !is_first do strings.write_string(b, `'\''`)
			is_first = false
			strings.write_string(b, part)
		}
		if strings.has_suffix(text, "'") do strings.write_string(b, `'\''`)
	}
	NEXT :: " \\\n  "
	b := strings.builder_make(allocator)
	strings.write_string(&b, "curl -X ")
	is_plain := true
	for c in transmute([]u8)e.method do if c < 'A' || c > 'Z' do is_plain = false
	if !is_plain do strings.write_byte(&b, '\'')
	quoted(&b, e.method)
	if !is_plain do strings.write_byte(&b, '\'')
	for h in e.request_headers {
		if strings.equal_fold(h.name, "host") || strings.equal_fold(h.name, "content-length") do continue
		if strings.has_prefix(h.name, "@") do continue // curl would send a file of that name
		strings.write_string(&b, NEXT + "-H '")
		quoted(&b, h.name)
		strings.write_string(&b, ": ")
		quoted(&b, h.value)
		strings.write_byte(&b, '\'')
	}
	is_text := utf8.valid_string(string(e.request_body)) && slice.contains(e.request_body, 0) == false
	if len(e.request_body) > 0 && is_text {
		strings.write_string(&b, NEXT + "--data-raw '")
		quoted(&b, string(e.request_body))
		strings.write_byte(&b, '\'')
	}
	strings.write_string(&b, NEXT + "'")
	quoted(&b, exchange_address(e))
	strings.write_byte(&b, '\'')
	if len(e.request_body) > 0 && !is_text do strings.write_string(&b, "\n# What was sent isn’t text, so it was left out.")
	else if len(e.request_body) < e.request_size && is_text do fmt.sbprintf(&b, "\n# Only the first %s of what was sent are here.", words_bytes(u64(len(e.request_body))))
	return strings.to_string(b)
}

// ── Connections ──

@(private = "file")
EXPORT_KINDS := [Flag]string {
	.Odd_Place = "suspiciousExecutionPath", .On_Schedule = "beaconing", .Sent_More = "highUploadRatio", .Not_Encrypted = "cleartextHTTP",
	.Bare_Address = "rawIPWithoutDNS", .Unusual_Port = "unusualPort", .Unsigned = "unsignedBinary", .Ad_Hoc = "adHocSigned",
	.First_Time = "firstTimeDomain", .Tracker = "knownTracker", .Harmful = "knownMalicious", .Rule_Matched = "firewallRuleMatch",
	.Secret_Sent = "sensitiveDataLeak", .Private_Lookups = "encryptedDNSBypass", .Lookup_Tunnel = "dnsTunneling", .Odd_Name = "suspiciousDGA",
	.File_Changed = "binaryTampered", .Odd_Greeting = "suspiciousJA4", .Odd_Certificate = "suspiciousCertificate", .Downloaded = "quarantinedBinary",
	.Just_Made = "freshlyDroppedBinary", .Hidden_Name = "cnameCloaking", .Around_VPN = "vpnBypassLeak", .Injected = "runtimeInjection",
}

@(private = "file")
EXPORT_SEVERITIES := [Severity]string{.Note = "Info", .Warning = "Warning", .Serious = "Critical"}

@(private = "file")
EXPORT_SIGNERS := [Signer_Kind]string {
	.Unknown = "unknown", .System = "apple" when ODIN_OS == .Darwin else "system", .Developer = "developerID", .Ad_Hoc = "adHoc", .Nobody = "unsigned",
}

@(private = "file")
EXPORT_SIGNER_WORDS := [Signer_Kind]string {
	.Unknown = "Unknown", .System = "Apple Signed" when ODIN_OS == .Darwin else "Part of the system",
	.Developer = "Developer ID" when ODIN_OS == .Darwin else "Signed by a developer", .Ad_Hoc = "Ad-Hoc Signed", .Nobody = "Unsigned",
}

@(private = "file")
EXPORT_STATES := [Flow_State]string{.Active = "active", .Closed = "closed", .Blocked = "blocked"}

// What was found, and what is only marked.
@(private = "file")
export_findings :: proc(f: ^Flow) -> []Finding {
	list := slice.clone_to_dynamic(f.findings[:], context.temp_allocator)
	left := f.flags
	for finding in list do left -= {finding.flag}
	for flag in left do append(&list, Finding{flag = flag})
	return list[:]
}

@(private = "file")
export_destination :: proc(f: ^Flow) -> string { return f.hello != nil && f.hello.name != "" ? f.hello.name : flow_destination(f) }

@(private = "file")
export_protocol :: proc(f: ^Flow) -> string {
	switch {
	case len(f.exchanges) > 0: return f.is_read ? "HTTPS" : "HTTP"
	case f.question != nil || f.remote_port == 53: return "DNS"
	case f.hello != nil || f.remote_port == 443: return f.transport == .UDP ? "QUIC" : "TLS"
	case f.remote_port == 80: return "HTTP"
	case f.remote_port == 22: return "SSH"
	}
	return f.transport == .UDP ? "UDP" : "TCP"
}

EXPORT_CSV_HEADER :: "started_at,last_activity_at,app,pid,bundle_id,executable_path,signing,direction,protocol,interface,is_vpn,local_host,local_port,destination,remote_ip,remote_port,asn,organization,country,bytes_out,bytes_in,state,blocked_by,anomalies\n"

// One line for each connection (RFC 4180).
export_flows_csv :: proc(flows: []^Flow, allocator := context.allocator) -> string {
	b := strings.builder_make(allocator)
	strings.write_string(&b, EXPORT_CSV_HEADER)
	for f in flows {
		found := strings.builder_make(context.temp_allocator)
		for finding, i in export_findings(f) do fmt.sbprintf(&found, i == 0 ? "%s:%s" : "; %s:%s", EXPORT_SEVERITIES[finding.severity], EXPORT_KINDS[finding.flag])
		p := f.program
		row := [?]string{
			moment_text(f.started), moment_text(f.last_moved), p.name, fmt.tprint(p.pid), p.bundle_id, p.path, EXPORT_SIGNERS[p.signer.kind],
			f.is_inbound ? "inbound" : "outbound", export_protocol(f), f.network, f.network == "" ? "" : f.is_vpn ? "true" : "false",
			address_text(f.local), fmt.tprint(f.local_port), export_destination(f), address_text(f.remote), fmt.tprint(f.remote_port),
			asn_text(f.owner), f.owner.organization, f.owner.country, fmt.tprint(f.out), fmt.tprint(f.inn),
			EXPORT_STATES[f.state], f.blocked_by, strings.to_string(found),
		}
		for field, i in row {
			if i > 0 do strings.write_byte(&b, ',')
			if strings.index_any(field, ",\"\n\r") < 0 {
				strings.write_string(&b, field)
				continue
			}
			strings.write_byte(&b, '"')
			for c in transmute([]u8)field {
				if c == '"' do strings.write_byte(&b, '"')
				strings.write_byte(&b, c)
			}
			strings.write_byte(&b, '"')
		}
		strings.write_byte(&b, '\n')
	}
	return strings.to_string(b)
}

// Everything Ice knows about these connections, with the names that the first Ice gave them.
export_flows_json :: proc(flows: []^Flow, allocator := context.allocator) -> string {
	w := Json_Writer{text = strings.builder_make(allocator)}
	json_begin(&w, '[')
	for f in flows do flow_json(&w, f)
	json_end(&w, ']')
	return strings.to_string(w.text)
}

@(private = "file")
flow_json :: proc(w: ^Json_Writer, f: ^Flow) {
	json_begin(w, '{')
	json_write(w, f.id, "id")
	json_write(w, moment_text(f.started), "startedAt")
	json_write(w, moment_text(f.last_moved), "lastActivityAt")
	if f.ended > 0 do json_write(w, moment_text(f.ended), "endedAt")
	json_write(w, f.is_inbound ? "inbound" : "outbound", "direction")
	json_write(w, f.transport == .UDP ? "udp" : "tcp", "transportProtocol")
	json_write(w, address_text(f.local), "localHost")
	json_write(w, f.local_port, "localPort")
	json_write(w, address_text(f.remote), "remoteHost")
	json_write(w, f.remote_port, "remotePort")
	json_put_some(w, f.host, "resolvedDomain")
	json_write(w, f.out, "bytesOut")
	json_write(w, f.inn, "bytesIn")
	if f.is_uncounted do json_write(w, true, "isUncounted")
	json_write(w, EXPORT_STATES[f.state], "state")
	json_put_some(w, f.blocked_by, "blockedByRuleName")
	json_put_some(w, f.network, "interfaceName")
	if f.network != "" do json_write(w, f.is_vpn, "isVPNInterface")
	json_write(w, f.is_read, "isDeepInspected")
	program_json(w, f.program)

	if f.owner.organization != "" {
		json_begin(w, '{', "ipIntelligence")
		json_write(w, f.owner.organization, "organization")
		json_put_some(w, asn_text(f.owner), "asn")
		json_put_some(w, f.owner.country, "countryCode")
		json_end(w, '}')
	}
	if len(f.cnames) > 0 {
		json_begin(w, '[', "dnsCnameChain")
		for name in f.cnames do json_write(w, name)
		json_end(w, ']')
	}
	json_begin(w, '[', "anomalies")
	for finding in export_findings(f) {
		json_begin(w, '{')
		json_write(w, EXPORT_KINDS[finding.flag], "kind")
		json_write(w, int(finding.severity) + 1, "severity")
		json_write(w, finding.title, "title")
		json_write(w, finding.detail, "detail")
		json_end(w, '}')
	}
	json_end(w, ']')
	if f.hello != nil do hello_json(w, f.hello)
	if f.question != nil do question_json(w, f.question)
	json_begin(w, '[', "httpExchanges")
	for &e in f.exchanges do exchange_json(w, &e)
	json_end(w, ']')
	json_begin(w, '[', "payloadChunks")
	for c in f.chunks {
		json_begin(w, '{')
		json_write(w, moment_text(c.at), "timestamp")
		json_write(w, c.is_outbound, "isOutbound")
		json_write(w, c.is_decrypted, "isDecrypted")
		json_put_bytes(w, c.bytes, "data")
		json_end(w, '}')
	}
	json_end(w, ']')
	json_begin(w, '{', "activity")
	if f.secured_at > 0 do json_write(w, max(0, f.secured_at - f.started), "securedAt")
	json_begin(w, '[', "samples")
	for s in f.activity.samples {
		json_begin(w, '{')
		json_write(w, s.offset, "t")
		json_write(w, s.out, "o")
		json_write(w, s.inn, "i")
		json_end(w, '}')
	}
	json_end(w, ']')
	json_end(w, '}')
	if f.is_abridged do json_write(w, true, "isAbridged")
	json_end(w, '}')
}

@(private = "file")
program_json :: proc(w: ^Json_Writer, p: ^Program) {
	json_begin(w, '{', "process")
	json_write(w, p.pid, "pid")
	json_write(w, p.name, "name")
	json_write(w, p.path, "executablePath")
	json_put_some(w, p.bundle_id, "bundleIdentifier")
	json_put_some(w, p.command, "command")
	json_write(w, p.user, "userID")
	json_begin(w, '{', "codeSigning")
	json_write(w, EXPORT_SIGNERS[p.signer.kind], "status")
	json_put_some(w, p.signer.team, "teamID")
	json_put_some(w, p.signer.id, "signingIdentifier")
	json_put_some(w, p.signer.hash, "cdHash")
	json_end(w, '}')
	json_begin(w, '[', "ancestry")
	for a in p.ancestry {
		json_begin(w, '{')
		json_write(w, a.pid, "pid")
		json_write(w, a.name, "name")
		json_write(w, a.path, "executablePath")
		json_end(w, '}')
	}
	json_end(w, ']')
	json_put_some(w, p.sha256, "binarySHA256")
	if p.changed_at > 0 do json_write(w, moment_text(p.changed_at), "binaryModifiedAt")
	json_put_some(w, p.starts_by, "launchPersistence")
	json_put_some(w, p.origin, "quarantineInfo")
	if p.acting.pid != 0 {
		json_write(w, p.acting.pid, "actingProcessPID")
		json_write(w, p.acting.name, "actingProcessName")
		json_write(w, p.acting.path, "actingExecutablePath")
	}
	if p.is_changed != .Unknown do json_write(w, p.is_changed == .No, "runtimeCodeSigningValid")
	if p.is_debugged != .Unknown do json_write(w, p.is_debugged == .Yes, "isDebugged")
	if len(p.injected) > 0 {
		json_begin(w, '[', "injectedLibraries")
		for library in p.injected do json_write(w, library)
		json_end(w, ']')
	}
	json_end(w, '}')
}

@(private = "file")
hello_json :: proc(w: ^Json_Writer, h: ^Hello) {
	json_begin(w, '{', "tlsInfo")
	json_put_some(w, h.name, "sni")
	json_begin(w, '[', "alpnProtocols")
	for p in h.protocols do json_write(w, p)
	json_end(w, ']')
	json_write(w, h.version, "tlsVersion")
	json_write(w, h.ciphers, "cipherSuiteCount")
	json_put_some(w, h.ja4, "ja4Fingerprint")
	if c := h.certificate; c != nil {
		json_begin(w, '{', "upstreamCert")
		json_put_some(w, c.subject, "subjectCommonName")
		json_put_some(w, c.issuer, "issuerCommonName")
		json_put_some(w, c.organization, "organization")
		json_write(w, c.sha256, "sha256Fingerprint")
		if c.not_before > 0 do json_write(w, moment_text(c.not_before), "notBefore")
		if c.not_after > 0 do json_write(w, moment_text(c.not_after), "notAfter")
		json_write(w, c.is_self_signed, "isSelfSigned")
		json_write(w, c.is_expired, "isExpired")
		json_end(w, '}')
	}
	json_end(w, '}')
}

@(private = "file")
question_json :: proc(w: ^Json_Writer, q: ^Name_Question) {
	json_begin(w, '{', "dnsInfo")
	json_write(w, q.id, "transactionID")
	json_write(w, q.is_response, "isResponse")
	json_write(w, q.name, "queryName")
	json_write(w, q.kind, "queryType")
	json_begin(w, '[', "answers")
	for a in q.answers {
		json_begin(w, '{')
		json_write(w, a.name, "name")
		json_write(w, a.kind, "type")
		json_write(w, a.value, "value")
		json_write(w, a.ttl, "ttl")
		json_end(w, '}')
	}
	json_end(w, ']')
	json_end(w, '}')
}

@(private = "file")
exchange_json :: proc(w: ^Json_Writer, e: ^Exchange) {
	json_begin(w, '{')
	json_write(w, e.id, "id")
	json_write(w, moment_text(e.at), "timestamp")
	json_write(w, e.method, "method")
	json_write(w, e.path, "path")
	json_put_some(w, e.host, "host")
	json_write(w, e.version, "httpVersion")
	json_put_headers(w, e.request_headers, "requestHeaders")
	json_put_bytes(w, e.request_body, "requestBody")
	json_write(w, e.request_size, "requestBodyTotalBytes")
	if e.status != 0 {
		json_write(w, e.status, "statusCode")
		json_write(w, e.reason, "statusReason")
		json_write(w, e.took * 1_000, "durationMs")
	}
	json_put_headers(w, e.answer_headers, "responseHeaders")
	json_put_bytes(w, e.answer_body, "responseBody")
	json_write(w, e.answer_size, "responseBodyTotalBytes")
	json_write(w, e.is_decrypted, "isDecrypted")
	json_begin(w, '[', "webSocketFrames")
	for frame in e.frames {
		json_begin(w, '{')
		json_write(w, moment_text(frame.at), "timestamp")
		json_write(w, frame.is_outbound, "isOutbound")
		json_write(w, frame.kind, "opcode")
		json_write(w, frame.preview, "payloadPreview")
		json_write(w, frame.size, "payloadSize")
		json_end(w, '}')
	}
	json_end(w, ']')
	json_end(w, '}')
}

// What Ice noticed, in the words of the window, with what somebody needs to look into it. Markdown.
export_findings_markdown :: proc(flows: []^Flow, now: Moment, allocator := context.allocator) -> string {
	// A name can't end the line it's on, or the marks around it.
	plain :: proc(text: string) -> string {
		out, _ := strings.replace_all(visible(text, 1_000), "`", "'", context.temp_allocator)
		return out
	}
	names :: proc(b: ^strings.Builder, list: []string) {
		for name, i in list do fmt.sbprintf(b, i == 0 ? "`%s`" : ", then `%s`", plain(name))
		strings.write_byte(b, '\n')
	}
	Group :: struct { first: ^Flow, count: int }
	b := strings.builder_make(allocator)
	fmt.sbprintf(&b, "# What Ice noticed\n\nSaved on %s.\n", moment_text(now))
	groups := make([dynamic]Group, context.temp_allocator)
	places := make(map[string]int, context.temp_allocator)
	for f in flows {
		if len(f.findings) == 0 && f.flags == {} do continue
		kinds := f.flags
		for finding in f.findings do kinds += {finding.flag}
		key := fmt.tprintf("%s\n%s\n%x", app_of(f.program).id, export_destination(f), transmute(u32)kinds)
		if at, is_known := places[key]; is_known {
			groups[at].count += 1
			continue
		}
		places[key] = len(groups)
		append(&groups, Group{f, 1})
	}
	if len(groups) == 0 do strings.write_string(&b, "\nNothing in these connections.\n")
	for g in groups {
		f, p := g.first, g.first.program
		app := plain(app_of(p).name)
		fmt.sbprintf(&b, "\n## %s to `%s:%d`\n\n", app, plain(export_destination(f)), f.remote_port)
		for finding in export_findings(f) {
			fmt.sbprintf(&b, "- **%s.** %s", words_reason(finding.flag), words_explanation(finding.flag, app))
			if finding.detail != "" do fmt.sbprintf(&b, " %s", plain(finding.detail))
			strings.write_byte(&b, '\n')
		}
		fmt.sbprintf(&b, "- Connections: %d\n- File: `%s`, %s\n", g.count, plain(p.path), EXPORT_SIGNER_WORDS[p.signer.kind])
		if p.sha256 != "" do fmt.sbprintf(&b, "- SHA-256: `%s`\n", plain(p.sha256))
		if len(p.ancestry) > 0 {
			strings.write_string(&b, "- Started by: ")
			list := make([]string, len(p.ancestry), context.temp_allocator)
			for a, i in p.ancestry do list[i] = a.name
			names(&b, list)
		}
		if f.network != "" do fmt.sbprintf(&b, "- Network: `%s`%s\n", plain(f.network), f.is_vpn ? " (VPN)" : "")
		if len(f.cnames) > 0 {
			strings.write_string(&b, "- Its name leads to: ")
			names(&b, f.cnames)
		}
	}
	return strings.to_string(b)
}
