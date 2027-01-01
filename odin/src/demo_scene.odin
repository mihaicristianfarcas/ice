package ice

import "core:fmt"
import "core:slice"
import "core:strings"

// The made-up connections that don't happen by chance: one that Ice read along, and one that a rule blocked. And what
// somebody could have set, a question, and a setup in the middle.

@(private = "file")
exchange_made :: proc(start: Moment, after: f64, method, path, sent_type, sent: string, status: int, reason, type: string, body: []u8, total := 0, frames: []Web_Frame = nil) -> (x: Exchange) {
	headers := make([dynamic]Header)
	append(&headers, Header{"Accept", "*/*"}, Header{"User-Agent", "fetchit/1.4"})
	if sent_type != "" do append(&headers, Header{"Content-Type", sent_type})
	x = {id = u64(after * 1000) + 1, at = start + after, method = method, path = path, host = "weather.example.dev", version = "HTTP/1.1", request_headers = headers[:], is_decrypted = true, took = 0.04 + after * 0.06, status = status, reason = reason, frames = frames}
	x.request_body, x.request_size = transmute([]u8)sent, len(sent)
	x.answer_body, x.answer_size = body, max(total, len(body))
	if type != "" do x.answer_headers = slice.clone([]Header{{"Content-Type", type}})
	return
}

// Requests and answers in the shapes they really come in: on one line, cut off, in a form, one event at a time.
@(private = "file")
exchanges_made :: proc(start: Moment) -> []Exchange {
	days := strings.builder_make()
	skies := [3]string{"clear", "rain", "snow"}
	strings.write_string(&days, `{"city":"Example Town","units":{"temperature":"C","wind":"km\/h"},"alerts":[],"days":[`)
	for day in 0 ..< 40 {
		if day > 0 do strings.write_byte(&days, ',')
		fmt.sbprintf(&days, `{{"day":%d,"high":%d,"low":%d,"sky":"%s","note":"Caf\u00e9 terraces open from ten, and the harbour ferry runs every half hour unless the wind is stronger than fifty."}}`, day + 1, 11 - day % 7, 4 - day % 3, skies[day % 3])
	}
	strings.write_string(&days, "]}")
	forecast := days.buf[:]
	events := strings.builder_make()
	for i in 1 ..= 4 do fmt.sbprintf(&events, "event: update\ndata: {{\"id\":%d,\"wind\":{{\"speed\":%d,\"from\":\"north-east\"}}}}\n\n", i, i * 3)
	picture := make([]u8, 908)
	copy(picture, "\x89PNG\r\n\x1a\n")
	for i in 0 ..< 900 do picture[i + 8] = u8(i * 37 % 256)
	page := `<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>Example Town</title><style>body{margin:0;color:#222}.day{padding:12px;border-radius:8px}</style></head><body><main class="days"><h1>Example Town</h1><p>Clear until the evening.</p></main></body></html>`
	messages := slice.clone([]Web_Frame{
		{start + 1.3, true, "text", `{"type":"subscribe","places":["home","harbour"],"every":60}`, 59},
		{start + 1.4, false, "text", `{"type":"wind","place":"harbour","now":{"speed":14,"from":"north-east","gusts":[18,21,19]},"since":"2026-01-01T08:00:00Z"}`, 122},
		{start + 1.5, false, "binary", "", 96},
	})
	json := "application/json; charset=utf-8"
	return slice.clone([]Exchange{
		exchange_made(start, 0.1, "GET", "/v1/forecast?city=Example+Town&days=40&fields=high%2Clow%2Csky&lang=en", "", "", 200, "OK", json, forecast),
		exchange_made(start, 0.6, "POST", "/v1/places", "application/json", `{"name":"Home","near":{"lat":44.4268,"lon":26.1025},"tags":["mine","daily"]}`, 403, "Forbidden", "text/plain", transmute([]u8)string("No")),
		exchange_made(start, 0.7, "GET", "/v1/history", "", "", 200, "OK", json, forecast[:4_000], len(forecast)),
		exchange_made(start, 0.8, "POST", "/login", "application/x-www-form-urlencoded", "user=someone%40example.com&remember=on&from=%2Fplaces%2Fhome&extra=%7B%22theme%22%3A%22dark%22%7D", 200, "OK", "text/html; charset=utf-8", transmute([]u8)page),
		exchange_made(start, 1.0, "GET", "/v1/wind", "", "", 200, "OK", "text/event-stream", events.buf[:]),
		exchange_made(start, 1.1, "GET", "/v1/map.png", "", "", 200, "OK", "image/png", picture),
		exchange_made(start, 1.2, "GET", "/v1/live", "", "", 101, "Switching Protocols", "", nil, 0, messages),
	})
}

DEMO_READ :: 9_001 // the one that was read
@(private = "file")
DEMO_BLOCKED :: 9_002

@(private = "file")
demo_program :: proc(d: ^Demo, name: string) -> ^Program {
	for &s in d.sources do if s.program.name == name do return &s.program
	return &d.sources[0].program
}

// `context.allocator` is the demo's arena. What is given away is copied from there.
demo_special :: proc(d: ^Demo, now: Moment, flows: ^[dynamic]^Flow, heap := context.allocator) {
	start := now - 70
	fetchit, safari := demo_program(d, "fetchit"), demo_program(d, "Safari")
	{
		f := Flow{id = DEMO_READ, program = fetchit, host = "weather.example.dev", started = start, last_moved = start + 1.9, ended = start + 1.9, secured_at = start + 0.06, out = 1_340, inn = 5_210, state = .Closed, greeting = true, is_read = true}
		f.local, f.local_port, f.remote, f.remote_port = address_v4(192, 168, 1, 4), 51_020, address_v4(203, 0, 113, 61), 443
		f.lookup = {start - 0.022, start - 0.002, address_v4(192, 0, 2, 53), 1}
		f.hello = &Hello{name = "weather.example.dev", version = "TLS 1.3", ciphers = 16, protocols = {"http/1.1"}}
		f.owner = {"Harbour Hosting", 64501, "NL"}
		activity_add(&f.activity, 0.1, 620, 0); activity_add(&f.activity, 0.4, 0, 4_100); activity_add(&f.activity, 0.9, 720, 1_110)
		append(&f.exchanges, ..exchanges_made(start))
		given_away(&f, flows, heap)
	}
	f := Flow{id = DEMO_BLOCKED, program = safari, host = "track.adwatch.example", started = now - 40, last_moved = now - 40, ended = now - 40, state = .Blocked, blocked_by = "Block adwatch.example"}
	f.local, f.local_port, f.remote, f.remote_port, f.owner = address_v4(192, 168, 1, 4), 51_044, address_v4(198, 51, 100, 78), 443, {"Adwatch", 64510, "US"}
	given_away(&f, flows, heap)
}

@(private = "file")
given_away :: proc(f: ^Flow, flows: ^[dynamic]^Flow, heap := context.allocator) {
	context.allocator = heap
	whole := wire_copy(f^)
	whole.owner = f.owner
	fresh := new(Flow)
	fresh^ = whole
	append(flows, fresh)
}

// Somebody has set a few things already.
demo_settle :: proc(e: ^Explorer, now: Moment) {
	c := e.control
	p := c.prefs
	p.is_set_up = true
	p.firewall.mode = .Rules
	p.firewall.rules = {
		{id = 1, name = "Block adwatch.example", is_on = true, action = .Block, site = "*.adwatch.example", created_at = now - 9_000},
		{id = 2, name = "Allow Mail", is_on = true, action = .Allow, bundle_id = "com.apple.mail" when ODIN_OS == .Darwin else "", path = "" when ODIN_OS == .Darwin else "/usr/bin/mail", signer = {kind = .System}, created_at = now - 8_000},
		{id = 3, name = "Block updater", is_on = false, action = .Block, path = "/tmp/.cache/updater", created_at = now - 7_000},
	}
	p.firewall.lists[.Harmful] = .Block
	p.reading.is_on = true
	p.reading.paths = {DEMO_TOOL}
	c.is_trusted = true
	prefs_set(e, p)
	e.store.judges_again = false
}

demo_ask :: proc(e: ^Explorer, now: Moment) {
	program := Program{name = "fetchit", file_name = "fetchit", path = DEMO_TOOL, pid = 700}
	ask := Ask{flow = 9_100, program = &program, host = "downloads.example.dev", remote = address_v4(203, 0, 113, 62), port = 443, at = now, expires_at = now + ASK_SECONDS}
	ask_add(e, wire_copy(ask))
}

// One made-up conversation, packet by packet: a lookup, the way in, a request, its answer in two pieces, and goodbye.
demo_packets :: proc(e: ^Explorer, f: ^Flow) {
	f := f != nil ? f : store_flow(e.store, DEMO_READ)
	if f == nil do return
	here, there := f.local, f.remote
	port, service := f.local_port != 0 ? f.local_port : 51_020, f.remote_port
	list := make([dynamic]Captured, context.temp_allocator)
	start := explorer_now(e) - 2
	mine, theirs := u32(1_000), u32(7_000)
	add :: proc(list: ^[dynamic]Captured, at: Moment, out: bool, here, there: Address, from, to: u16, sequence, acknowledged: u32, flags: u8, said: string, name: string) {
		tcp := make([dynamic]u8, context.temp_allocator)
		put16 :: proc(b: ^[dynamic]u8, v: u16) { append(b, u8(v >> 8), u8(v)) }
		put32 :: proc(b: ^[dynamic]u8, v: u32) { append(b, u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v)) }
		a, b := out ? here : there, out ? there : here
		put16(&tcp, out ? from : to); put16(&tcp, out ? to : from)
		put32(&tcp, sequence); put32(&tcp, acknowledged)
		append(&tcp, 0x50, flags)
		put16(&tcp, 65_535); put16(&tcp, 0); put16(&tcp, 0)
		append(&tcp, said)
		// The sum is over the two addresses as well.
		whole := make([dynamic]u8, context.temp_allocator)
		append(&whole, ..a.bytes[:4]); append(&whole, ..b.bytes[:4])
		put16(&whole, 6); put16(&whole, u16(len(tcp)))
		append(&whole, ..tcp[:])
		sum := internet_checksum(whole[:])
		tcp[16], tcp[17] = u8(sum >> 8), u8(sum)
		p := make([dynamic]u8, context.temp_allocator)
		near, far := [6]u8{0x02, 0, 0x5e, 0, 0, 4}, [6]u8{0x02, 0, 0x5e, 0, 0, 1}
		if !out do near, far = far, near
		append(&p, ..far[:]); append(&p, ..near[:])
		put16(&p, 0x0800)
		append(&p, 0x45, 0)
		put16(&p, u16(20 + len(tcp))); put16(&p, u16(sequence)); put16(&p, 0x4000)
		append(&p, 64, 6, 0, 0)
		append(&p, ..a.bytes[:4]); append(&p, ..b.bytes[:4])
		head := internet_checksum(p[14:34])
		p[24], p[25] = u8(head >> 8), u8(head)
		append(&p, ..tcp[:])
		append(list, Captured{at = at, size = len(p), link = 1, pid = 700, program = name, network = "en0", bytes = p[:]})
	}
	name := f.program.file_name
	say :: proc(list: ^[dynamic]Captured, at: Moment, out: bool, f: ^Flow, here, there: Address, port, service: u16, mine, theirs: ^u32, flags: u8, said: string, name: string) {
		add(list, at, out, here, there, port, service, out ? mine^ : theirs^, out ? theirs^ : mine^, flags, said, name)
		n := u32(len(said)) + (flags & (TCP_SYN | TCP_FIN) != 0 ? 1 : 0)
		if out do mine^ += n
		else do theirs^ += n
	}
	request := "GET /v1/places HTTP/1.1\r\nHost: weather.example.dev\r\nAccept: */*\r\nUser-Agent: fetchit/1.4\r\n\r\n"
	body := `{"places":[{"name":"Home","near":{"lat":44.4268,"lon":26.1025}},{"name":"Harbour","near":{"lat":44.1598,"lon":28.6348}}]}`
	answer := fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	say(&list, start, true, f, here, there, port, service, &mine, &theirs, TCP_SYN, "", name)
	say(&list, start + 0.021, false, f, here, there, port, service, &mine, &theirs, TCP_SYN | TCP_ACK, "", name)
	say(&list, start + 0.0212, true, f, here, there, port, service, &mine, &theirs, TCP_ACK, "", name)
	say(&list, start + 0.022, true, f, here, there, port, service, &mine, &theirs, TCP_ACK | TCP_PSH, request, name)
	say(&list, start + 0.046, false, f, here, there, port, service, &mine, &theirs, TCP_ACK, "", name)
	say(&list, start + 0.071, false, f, here, there, port, service, &mine, &theirs, TCP_ACK, answer[:120], name)
	say(&list, start + 0.072, false, f, here, there, port, service, &mine, &theirs, TCP_ACK | TCP_PSH, answer[120:], name)
	say(&list, start + 0.0725, true, f, here, there, port, service, &mine, &theirs, TCP_ACK, "", name)
	say(&list, start + 1.4, true, f, here, there, port, service, &mine, &theirs, TCP_FIN | TCP_ACK, "", name)
	say(&list, start + 1.421, false, f, here, there, port, service, &mine, &theirs, TCP_FIN | TCP_ACK, "", name)
	packets_came(e, list[:])
}
