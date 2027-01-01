package ice

import "core:encoding/hex"
import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"

// Everything in these tests lives until their end.
@(private = "file")
laid_out :: proc(text: string, type := "") -> Readable { return readable_make(transmute([]u8)text, type, allocator = context.temp_allocator) }

@(private = "file")
expect_laid_out :: proc(t: ^testing.T, text, type, wanted: string, loc := #caller_location) {
	testing.expect_value(t, laid_out(text, type).text, wanted, loc)
}

@(private = "file")
expect_names :: proc(t: ^testing.T, r: Readable, wanted: []string, loc := #caller_location) {
	names := make([]string, len(r.names), context.temp_allocator)
	for s, i in r.names do names[i] = r.text[s.from:s.to]
	testing.expectf(t, slice.equal(names, wanted), "%q", names, loc = loc)
}

@(private = "file")
squeezed :: proc(text: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	for r in text do if !strings.is_space(r) do strings.write_rune(&b, r)
	return strings.to_string(b)
}

// ── JSON ──

@(test)
json_is_indented_and_keeps_its_order_and_its_numbers :: proc(t: ^testing.T) {
	r := laid_out(`{"zebra":1.10,"apple":{"big":12345678901234567890,"none":null},"list":["a","b"],"empty":{},"void":[]}`, "application/json")
	testing.expect_value(t, r.text, `{
  "zebra": 1.10,
  "apple": {
    "big": 12345678901234567890,
    "none": null
  },
  "list": ["a", "b"],
  "empty": {},
  "void": []
}`)
	expect_names(t, r, {`"zebra":`, `"apple":`, `"big":`, `"none":`, `"list":`, `"empty":`, `"void":`})
	testing.expect(t, !r.is_cut && r.kind == .Json && r.title == "JSON")
}

@(test)
json_is_recognised_whatever_the_headers_call_it :: proc(t: ^testing.T) {
	for type in ([]string{"", "text/plain", "text/html; charset=utf-8", "application/vnd.api+json"}) {
		expect_laid_out(t, ` {"a":[{"b":true}]}`, type, "{\n  \"a\": [\n    {\n      \"b\": true\n    }\n  ]\n}")
	}
}

@(test)
numbers_share_a_line_and_long_words_dont :: proc(t: ^testing.T) {
	b := strings.builder_make(context.temp_allocator)
	for i in 0 ..< 100 do fmt.sbprintf(&b, i == 0 ? "%d" : ",%d", i)
	testing.expect_value(t, strings.count(laid_out(fmt.tprintf(`{{"n":[%s]}}`, strings.to_string(b))).text, "\n"), 2)
	w := strings.repeat("w", 50, context.temp_allocator)
	expect_laid_out(t, fmt.tprintf(`["%s","%s"]`, w, w), "", fmt.tprintf("[\n  \"%s\",\n  \"%s\"\n]", w, w))
}

@(test)
json_that_was_cut_off_is_laid_out_as_far_as_it_goes :: proc(t: ^testing.T) {
	whole := `{"days":[{"high":11,"sky":"clear"},{"high":9,"sky":"ra\u00eeny"}],"ok":true}`
	for n in 2 ..< len(whole) {
		r := laid_out(whole[:n], "application/json")
		testing.expectf(t, r.is_cut && strings.has_prefix(r.text, "{"), "%d", n)
		if n > 10 do testing.expectf(t, strings.contains(r.text, "\n  \"days\": ["), "%d", n)
	}
}

@(test)
letters_written_as_codes_become_letters_and_hidden_marks_stay_codes :: proc(t: ^testing.T) {
	expect_laid_out(t, `["caf\u00e9 \ud83d\ude00 a\/b","\u202e\u0000\u0022\\ \n\ud83d"]`, "", `["café 😀 a/b", "\u202e\u0000\u0022\\ \n\ud83d"]`)
}

@(test)
several_values_and_what_sites_put_in_front_are_read :: proc(t: ^testing.T) {
	expect_laid_out(t, "{\"a\":1}\n{\"a\":2}\n", "application/x-ndjson", "{\n  \"a\": 1\n}\n{\n  \"a\": 2\n}")
	expect_laid_out(t, ")]}'\n[1,2]", "application/json", ")]}'\n[1, 2]")
	testing.expect(t, strings.has_prefix(laid_out(`42["hello",{"a":1}]`, "application/json").text, "42\n[\n  \"hello\",\n  {"))
}

@(test)
what_only_looks_like_json_is_left_alone :: proc(t: ^testing.T) {
	for text in ([]string{"[INFO] started", "{ color: red }", "[1] first\n[2] second", "{\"a\":1}}", "[1,]", "{\"a\" 1}"}) do expect_laid_out(t, text, "", text)
}

@(test)
a_hundred_thousand_brackets_neither_stop_it_nor_fill_the_memory :: proc(t: ^testing.T) {
	begun := time.tick_now()
	r := laid_out(strings.repeat("[", 100_000, context.temp_allocator))
	testing.expect(t, r.is_cut && len(r.text) < 100_000 * 64)
	testing.expect(t, laid_out(strings.repeat("<a>", 50_000, context.temp_allocator)).text != "")
	testing.expect(t, laid_out(strings.repeat("<a></b>", 30_000, context.temp_allocator)).text != "")
	testing.expect(t, time.tick_since(begun) < 5 * time.Second)
}

// ── Everything else ──

@(test)
forms_and_queries_show_one_pair_per_line :: proc(t: ^testing.T) {
	r := laid_out("city=S%C3%A3o+Paulo&days=2&flag&data=%7B%22a%22%3A1%7D&odd=%zz&turn=%E2%80%AE", "application/x-www-form-urlencoded")
	testing.expect_value(t, r.text, "city: São Paulo\ndays: 2\nflag\ndata: {\n  \"a\": 1\n}\nodd: %zz\nturn: %E2%80%AE")
	expect_names(t, r, {"city:", "days:", "data:", `"a":`, "odd:", "turn:"})
	testing.expect_value(t, readable_query("q=a%26b&x=", context.temp_allocator).text, "q: a&b\nx: ")
}

@(test)
event_streams_lay_out_what_they_carry :: proc(t: ^testing.T) {
	expect_laid_out(t, "event: start\r\ndata: {\"a\":1}\r\n\r\ndata: [DONE]\r\n", "text/event-stream", "event: start\ndata: {\n  \"a\": 1\n}\n\ndata: [DONE]\n")
}

@(test)
uploads_show_each_part :: proc(t: ^testing.T) {
	body := "--Mark\r\nContent-Disposition: form-data; name=\"info\"\r\n\r\n{\"a\":1}\r\n--Mark\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\x01\x02\r\n--Mark--\r\n"
	r := laid_out(body, "multipart/form-data; boundary=Mark")
	testing.expect_value(t, r.text, "Content-Disposition: form-data; name=\"info\"\n\n{\n  \"a\": 1\n}\n\nContent-Type: image/png\n\nA PNG picture, 7 bytes")
	testing.expect(t, !r.is_cut && r.kind == .Upload)
	testing.expect(t, laid_out(body[:len(body) - 12], "multipart/form-data; boundary=Mark").is_cut)
}

@(test)
pages_on_one_line_get_a_line_per_tag :: proc(t: ^testing.T) {
	page := "<!DOCTYPE html><html><head><meta charset=utf-8><title>Hello there</title><script>if(a){b();c('x;y')}else{d=/[;{]/g}</script></head><body><ul><li>One<li>Two</ul><p class=\"a>b\">Some <b>bold</b> words</p><br></body></html>"
	r := laid_out(page, "text/html")
	for part in ([]string{
		"\n    <title>Hello there</title>\n",
		"\n    <ul>\n      <li>\n        One\n      <li>\n        Two\n    </ul>\n",
		"<p class=\"a>b\">\n      Some\n      <b>bold</b>\n      words\n    </p>",
		"\n    <script>\n      if(a){\n        b();\n        c('x;y')\n      } else{\n        d=/[;{]/g\n      }\n    </script>\n",
	}) {
		testing.expectf(t, strings.contains(r.text, part), "%q in %s", part, r.text)
	}
	testing.expect_value(t, squeezed(r.text), squeezed(page))
	testing.expect(t, strings.has_suffix(r.text, "\n  </body>\n</html>"))

	words := strings.repeat("word ", 30, context.temp_allocator)
	data := laid_out(fmt.tprintf("<html><script type=\"application/json\">{{\"a\":{{\"b\":1}}}}</script><p>%s</p></html>", words), "text/html")
	testing.expect(t, strings.contains(data.text, "\n    {\n      \"a\": {\n        \"b\": 1\n      }\n    }\n  </script>"))
	has_name: bool
	for s in data.names do if data.text[s.from:s.to] == `"b":` do has_name = true
	testing.expect(t, has_name)
}

@(test)
scripts_and_styles_on_one_line_get_a_line_per_statement :: proc(t: ^testing.T) {
	script := "function a(b){for(var i=0;i<9;i++){c(`x;${b?{d:1}:'}'};y`)}var r=/[/;{]+/g,s=\"a;{b\";return function(){return{e:1}}}/* a;b */a({f:function(){g();h()}});try{x()}catch(e){}"
	r := laid_out(script, "application/javascript")
	testing.expect(t, strings.contains(r.text, "\n  for(var i=0;i<9;i++){\n    c(`x;${b?{d:1}:'}'};y`)\n  }\n"))
	testing.expect(t, strings.contains(r.text, "var r=/[/;{]+/g,s=\"a;{b\";\n"))
	testing.expect_value(t, squeezed(r.text), squeezed(script))

	style := strings.concatenate({".a{color:red;background:url(//cdn.example/a;b.png)}@media (max-width:9px){.b{margin:0}.c{padding:0;top:0}}", strings.repeat(".d{left:0}", 9, context.temp_allocator)}, context.temp_allocator)
	r = laid_out(style, "text/css")
	testing.expect(t, strings.has_prefix(r.text, ".a{\n  color:red;\n  background:url(//cdn.example/a;b.png)\n}\n@media (max-width:9px){\n  .b{\n    margin:0\n  }\n  .c{\n    padding:0;\n    top:0\n  }\n}\n.d{\n  left:0\n}\n"))
	testing.expect_value(t, squeezed(r.text), squeezed(style))
}

@(test)
what_people_wrote_with_lines_of_its_own_stays_as_it_is :: proc(t: ^testing.T) {
	text := "<p>\n   a { b; }\n</p>\n"
	for type in ([]string{"text/html", "application/javascript", "text/css", "text/plain"}) do expect_laid_out(t, text, type, text)
}

@(test)
text_in_other_alphabets_is_read_and_a_letter_cut_in_half_is_left_out :: proc(t: ^testing.T) {
	expect_laid_out(t, "\xff\xfep\x00r\x00\xea\x00t\x00", "", "prêt")
	expect_laid_out(t, "\xfe\xff\x00p\x00r\x00\xea\x00t", "", "prêt")
	expect_laid_out(t, "caf\xe9 \x80", "text/plain; charset=iso-8859-1", "café €")
	snow := "snow ❄"
	r := laid_out(snow[:len(snow) - 1])
	testing.expect(t, r.text == "snow " && r.kind == .Text)
}

@(test)
bytes_say_what_they_are :: proc(t: ^testing.T) {
	r := laid_out("\xff\xd8\xff\xe0\x00\x01", "image/jpeg")
	testing.expect(t, r.kind == .Bytes && r.title == "A JPEG picture" && strings.has_prefix(r.text, "000000  ff d8 ff e0"))
	testing.expect_value(t, readable_note(&r, 6, 6), "A JPEG picture, so these are its bytes")
	zstd := transmute([]u8)string("\x28\xb5\x2f\xfd\x00\x01")
	r = readable_make(zstd, "application/json", "zstd", context.temp_allocator)
	testing.expect_value(t, readable_note(&r, 6, 6), "Packed with zstd, which Ice can’t open, so these are its bytes")
	// Ice opened it when it arrived, and the header still calls it packed.
	r = readable_make(transmute([]u8)string("\xff\xd8\xff\xe0\x00\x01"), "image/jpeg", "gzip", context.temp_allocator)
	testing.expect(t, r.packing == "" && r.title == "A JPEG picture")
	r = readable_make({0, 1, 2, 0xff}, "", "gzip", context.temp_allocator)
	testing.expect_value(t, readable_note(&r, 4, 4), "Not text, so these are its bytes")
	r = laid_out("plain words")
	testing.expect_value(t, readable_note(&r, 11, 5_000), "The first 11 bytes")
	testing.expect_value(t, readable_note(&r, 11, 11), "")
	r = laid_out(`{"a":`)
	testing.expect_value(t, readable_note(&r, 5, 5), "Only the beginning")
}

// Written by another program.
@(private = "file")
PLIST :: "62706c6973743030d10102546e616d6553496365080b100000000000000101000000000000000300000000000000000000000000000014"
@(private = "file")
PLIST_OF_ALL :: "62706c6973743030d40102030405061011546e616d65557061727473547768656e546e6f6e6557496365203c263ea90708090a0b0c0d0e0f100113fffffffffffffffe11012c130000010000000000234004000000000000096100e94361626380053341c87360c8000000d00811161c21262e383a43464f58595c60626b000000000000010100000000000000120000000000000000000000000000006c"

@(test)
property_lists_are_opened :: proc(t: ^testing.T) {
	small, _ := hex.decode(transmute([]u8)string(PLIST), context.temp_allocator)
	r := readable_make(small, allocator = context.temp_allocator)
	testing.expect_value(t, r.text, "<plist version=\"1.0\">\n<dict>\n  <key>name</key>\n  <string>Ice</string>\n</dict>\n</plist>")
	testing.expect(t, r.kind == .Page && r.title == "A property list")
	all, _ := hex.decode(transmute([]u8)string(PLIST_OF_ALL), context.temp_allocator)
	expected := `<plist version="1.0">
<dict>
  <key>name</key>
  <string>Ice &lt;&amp;></string>
  <key>parts</key>
  <array>
    <integer>1</integer>
    <integer>-2</integer>
    <integer>300</integer>
    <integer>1099511627776</integer>
    <real>2.5</real>
    <true/>
    <string>é</string>
    <data>YWJj</data>
    <uid>5</uid>
  </array>
  <key>when</key>
  <date>2026-12-31T17:00:00Z</date>
  <key>none</key>
  <dict/>
</dict>
</plist>`
	testing.expect_value(t, readable_make(all, allocator = context.temp_allocator).text, expected)
	// A list that is inside itself, twice.
	loop := make([dynamic]u8, context.temp_allocator)
	append(&loop, "bplist00")
	append(&loop, 0xa2, 0, 0, 8)
	for _ in 0 ..< 6 do append(&loop, 0)
	append(&loop, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11)
	r = readable_make(loop[:], allocator = context.temp_allocator)
	testing.expect(t, r.is_cut && strings.has_prefix(r.text, "<plist"))
}

@(test)
numbered_fields_are_read_without_their_names :: proc(t: ^testing.T) {
	inner, outer := make([dynamic]u8, context.temp_allocator), make([dynamic]u8, context.temp_allocator)
	protobuf_put_bytes(&inner, 1, transmute([]u8)string("macOS-27.3"))
	protobuf_put_number(&inner, 2, 42)
	protobuf_put_bytes(&outer, 1, transmute([]u8)string("telemetry.batch"))
	protobuf_put_bytes(&outer, 2, inner[:])
	protobuf_put_number(&outer, 3, 1_700_000_000)
	append(&outer, 4 << 3 | 1, 0, 0, 0, 0, 0, 0, 0xf8, 0x3f, 5 << 3 | 5, 0, 0, 0, 0)
	protobuf_put_number(&outer, 6, max(u64)) // minus one
	protobuf_put_bytes(&outer, 7, {0xff, 0, 1})

	r := readable_make(outer[:], "application/x-protobuf", allocator = context.temp_allocator)
	testing.expect_value(t, r.text, fmt.tprintf(`// Protobuf Wire Decode (%d B, 7 fields)
1: "telemetry.batch"
2 {{
  1: "macOS-27.3"
  2: 42
}}
3: 1700000000
4: 0x3ff8000000000000  // double: 1.5
5: 0x00000000  // fixed32
6: 18446744073709551615
7: <ff 00 01 (3 B)>`, len(outer)))
	expect_names(t, r, {"1:", "2", "1:", "2:", "3:", "4:", "5:", "6:", "7:"})

	frame := slice.concatenate([][]u8{{0, 0, 0, 0, u8(len(outer))}, outer[:], {0, 0, 0, 0, 0}}, context.temp_allocator)
	r = readable_make(frame, "application/grpc+proto", allocator = context.temp_allocator)
	testing.expect(t, strings.has_prefix(r.text, "// gRPC Frame #1 (") && strings.has_suffix(r.text, "\n\n// gRPC Frame #2 (0 B)\n{}"))
	r = readable_make(frame[:len(frame) - 5], allocator = context.temp_allocator)
	testing.expect(t, r.kind == .Fields, "also without a word about it")
	_, _, ok := protobuf_parse({0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	testing.expect(t, !ok)
}

// ── Conversations ──

@(test)
a_conversation_shows_headers_and_lays_out_each_body :: proc(t: ^testing.T) {
	first := "POST /a HTTP/1.1\r\nHost: example.dev\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"a\":1}"
	twice := strings.concatenate({first, first}, context.temp_allocator)
	r := readable_conversation(transmute([]u8)twice, context.temp_allocator)
	one := "POST /a HTTP/1.1\nHost: example.dev\nContent-Type: application/json\nContent-Length: 7\n\n{\n  \"a\": 1\n}"
	testing.expect_value(t, r.text, strings.concatenate({one, "\n\n", one}, context.temp_allocator))
	testing.expect(t, len(r.names) > 0 && r.text[r.names[0].from:r.names[0].to] == "Host:" && r.kind == .Conversation)
	// The rest never came.
	half := readable_conversation(transmute([]u8)first[:len(first) - 3], context.temp_allocator)
	testing.expect(t, strings.has_suffix(half.text, "\n\n{\n  \"a\": ") && half.is_cut)
	testing.expect_value(t, readable_conversation(transmute([]u8)string("hello"), context.temp_allocator).text, "hello")
	packed := slice.concatenate([][]u8{transmute([]u8)fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(GZIP_SAMPLE)), GZIP_SAMPLE}, context.temp_allocator)
	testing.expect(t, strings.has_suffix(readable_conversation(packed, context.temp_allocator).text, "{\n  \"secret\": \"hello-from-gzip\",\n  \"count\": 42\n}"))
}

// ── Speed and noise ──

@(test)
the_most_ice_keeps_of_a_body_is_laid_out_in_a_blink :: proc(t: ^testing.T) {
	item := `{"id":1234,"name":"An example","tags":["one","two"],"where":{"lat":44.42,"lon":26.1},"url":"https:\/\/example.dev\/a"},`
	b := strings.concatenate({"[", strings.repeat(item, BODY_MAX / len(item), context.temp_allocator), "1]"}, context.temp_allocator)
	begun := time.tick_now()
	r := readable_make(transmute([]u8)b, "application/json")
	defer readable_free(&r)
	testing.expect(t, r.kind == .Json && !r.is_cut)
	// Generous, because every other test runs at the same time.
	took := time.tick_since(begun)
	testing.expectf(t, took < 2 * time.Second, "%v", took)
}

@(test)
damaged_bodies_never_break_the_reader :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise_seeded(&state, 21)
	message := make([dynamic]u8)
	defer delete(message)
	protobuf_put_bytes(&message, 1, transmute([]u8)string("hello"))
	protobuf_put_number(&message, 2, max(u64))
	protobuf_put_bytes(&message, 3, slice.clone(message[:], context.temp_allocator))
	append(&message, 4 << 3 | 1, 0, 0, 0, 0, 0, 0, 0xf0, 0x7f)
	list, _ := hex.decode(transmute([]u8)string(PLIST_OF_ALL))
	defer delete(list)
	bodies := [?][2]string{
		{"application/json", `{"a":[1,-2.5e9,true,null,{"b":"\u00e9\"\\"}],"":[]}`},
		{"text/html", "<!doctype html><p class='a'>one<br>two</p><script>if(a<b){c()}</script><!-- x --><p>a line that is longer than what people write by hand, so that it is laid out"},
		{"application/xml", `<?xml version="1.0"?><a b="c"><![CDATA[<x>]]><d/>text</a> and enough more to be longer than what somebody would write by hand on one line`},
		{"application/x-www-form-urlencoded", "a=b+c&d=%E2%82%AC&e&%=%"},
		{"multipart/form-data; boundary=xx", "--xx\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--xx\r\nContent-Type: application/json\r\n\r\n{\"c\":1}\r\n--xx--\r\n"},
		{"text/event-stream", "event: a\ndata: {\"b\":1}\n\ndata: [DONE]\n\n"},
		{"text/css", "a{b:c;d:url(e)}@media x{f{g:h}}a{b:c;d:url(e)}@media x{f{g:h}}a{b:c;d:url(e)}@media x{f{g:h}}a{b:c;d:url(e)}@media x{f{g:h}}"},
		{"application/javascript", "function a(b){for(var i=0;i<9;i++){c(`x;${b?{d:1}:'}'};y`)}var r=/[/;{]+/g,s=\"a;{b\";return function(){return{e:1}}}/* a;b */a({f:1})"},
		{"application/grpc", string(message[:])},
		{"", string(list)},
		{"text/plain; charset=iso-8859-1", "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Type: application/json\r\n\r\n{\"a\":[1,2,3]}HTTP/1.1 204 No Content\r\n\r\n"},
	}
	samples: [len(bodies)][]u8
	for b, i in bodies do samples[i] = transmute([]u8)b[1]
	slowest: time.Duration
	for round in 0 ..< NOISE_ROUNDS / 2 {
		data := damage(samples[:])
		if round % 16 == 0 do data = slice.concatenate([][]u8{{0, 0, 0, 0, u8(len(message))}, damage({message[:]})}, context.temp_allocator)
		begun := time.tick_now()
		for type in ([]string{rand.choice(bodies[:])[0], ""}) {
			r := readable_make(data, type, round % 4 == 0 ? "gzip" : "")
			last := 0
			for s in r.names {
				if !testing.expect(t, s.from >= last && s.to >= s.from && s.to <= len(r.text), "names are in order and inside the text") do return
				last = s.from
			}
			readable_free(&r)
		}
		r := readable_conversation(data)
		readable_free(&r)
		r = readable_query(string(data))
		readable_free(&r)
		slowest = max(slowest, time.tick_since(begun))
		free_all(context.temp_allocator)
	}
	testing.expect(t, slowest < 2 * time.Second, "nobody should be able to keep Ice busy with something small")
}
