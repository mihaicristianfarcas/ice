package ice

import "core:encoding/json"
import "core:fmt"
import "core:strings"
import "core:testing"

// Everything in these tests lives until their end.

@(private = "file")
upload :: proc() -> Exchange {
	return {
		id = 7, at = 1_798_736_709.25, method = "POST", path = "/upload?foo=b%20r&x=1+2&flag", host = "collector.example.com", version = "HTTP/1.1",
		request_headers = make_headers({"Host", "collector.example.com"}, {"Authorization", "Bearer it's \"secret\""}, {"Content-Type", "application/json"}, {"Content-Length", "11"}),
		request_body = transmute([]u8)string(`{"a":"it's"}`), request_size = 12,
		status = 200, reason = "OK", answer_headers = make_headers({"Content-Type", "image/png"}),
		answer_body = transmute([]u8)string("\x89PNG\x00"), answer_size = 5, took = 0.0425, is_decrypted = true,
	}
}

@(private = "file")
make_headers :: proc(list: ..Header) -> []Header {
	out := make([]Header, len(list), context.temp_allocator)
	copy(out, list)
	return out
}

@(private = "file")
wine :: proc() -> ^Flow {
	f, p := new(Flow, context.temp_allocator), new(Program, context.temp_allocator)
	p^ = {path = "/opt/wine/bin/wine", name = "Wine `Devel`", pid = 808, bundle_id = "org.winehq.wine", sha256 = "abcdef1234567890", signer = {kind = .Ad_Hoc}}
	p.ancestry = make([]Ancestor, 2, context.temp_allocator)
	p.ancestry[0], p.ancestry[1] = {5, "zsh", "/bin/zsh"}, {4, "Terminal", "/Terminal"}
	f^ = {id = 1, program = p, host = "valve.example.net", started = 1_798_736_709, last_moved = 1_798_736_719, out = 500_000, inn = 5_000, network = "en0"}
	f.local, f.remote, f.local_port, f.remote_port = address_v4(192, 168, 0, 5), address_v4(162, 254, 197, 52), 50_000, 443
	f.owner = {"Valve, Inc.", 32_590, "US"}
	f.flags = {.Ad_Hoc, .Sent_More}
	f.findings.allocator = context.temp_allocator
	append(&f.findings, Finding{.Sent_More, .Warning, "High upload", "500 KB out,\n5 KB in."})
	return f
}

@(test)
requests_are_saved_so_that_browsers_can_open_them :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	list := []Exchange{upload()}
	text := export_har(list, "1.0")
	root, problem := json.parse(transmute([]u8)text, .JSON, true)
	if !testing.expectf(t, problem == nil, "%v in %s", problem, text) do return
	log := root.(json.Object)["log"].(json.Object)
	testing.expect_value(t, log["version"].(json.String), "1.2")
	testing.expect_value(t, log["creator"].(json.Object)["version"].(json.String), "1.0")
	entries := log["entries"].(json.Array)
	if !testing.expect_value(t, len(entries), 1) do return
	entry := entries[0].(json.Object)
	testing.expect_value(t, entry["startedDateTime"].(json.String), moment_text(1_798_736_709.25, true))
	request, answer := entry["request"].(json.Object), entry["response"].(json.Object)
	testing.expect_value(t, request["url"].(json.String), "https://collector.example.com/upload?foo=b%20r&x=1+2&flag")
	query := request["queryString"].(json.Array)
	if testing.expect_value(t, len(query), 3) {
		testing.expect_value(t, query[0].(json.Object)["value"].(json.String), "b r")
		testing.expect_value(t, query[1].(json.Object)["value"].(json.String), "1+2")
	}
	testing.expect_value(t, request["postData"].(json.Object)["text"].(json.String), `{"a":"it's"}`)
	testing.expect_value(t, request["headers"].(json.Array)[1].(json.Object)["value"].(json.String), `Bearer it's "secret"`)
	content := answer["content"].(json.Object)
	testing.expect(t, content["encoding"].(json.String) == "base64" && content["text"].(json.String) == "iVBORwA=")
}

@(test)
a_moment_is_written_as_the_standard_says :: proc(t: ^testing.T) {
	testing.expect_value(t, moment_text(0), "1970-01-01T00:00:00Z")
	testing.expect_value(t, moment_text(951_782_400.5, true), "2000-02-29T00:00:00.500Z")
	testing.expect_value(t, moment_text(-5), "1970-01-01T00:00:00Z")
	testing.expect_value(t, moment_text(1e30), "2255-03-14T16:00:00Z")
}

@(test)
a_request_can_be_sent_again_and_cant_run_anything_else :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	e := upload()
	testing.expect_value(t, exchange_curl(&e), `curl -X POST \
  -H 'Authorization: Bearer it'\''s "secret"' \
  -H 'Content-Type: application/json' \
  --data-raw '{"a":"it'\''s"}' \
  'https://collector.example.com/upload?foo=b%20r&x=1+2&flag'`)
	e = {method = "GET;ls", path = "/'; rm -rf ~;'", host = "x", request_body = {0, 1}, request_size = 2, version = "HTTP/1.1"}
	testing.expect_value(t, exchange_curl(&e), `curl -X 'GET;ls' \
  'http://x/'\''; rm -rf ~;'\'''
# What was sent isn’t text, so it was left out.`)
}

@(test)
connections_are_saved_as_a_table_and_as_json :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	f := wine()
	csv := export_flows_csv({f, f})
	lines := strings.split_lines(csv)
	testing.expect_value(t, len(lines), 4)
	testing.expect_value(t, lines[1], strings.concatenate({moment_text(f.started), ",", moment_text(f.last_moved), ",Wine `Devel`,808,org.winehq.wine,/opt/wine/bin/wine,adHoc,outbound,TLS,en0,false,192.168.0.5,50000,valve.example.net,162.254.197.52,443,AS32590,\"Valve, Inc.\",US,500000,5000,active,,Warning:highUploadRatio; Info:adHocSigned"}))
	testing.expect_value(t, strings.count(lines[0], ","), 23)

	append(&f.exchanges, upload())
	f.hello = &Hello{name = "sni.example", protocols = {"h2"}, version = "TLS 1.3", ciphers = 3, ja4 = "t13", certificate = &Certificate_Info{subject = "a\x00\u2028b"}}
	f.question = &Name_Question{name = "a.example", kind = "A", answers = {{"a.example", "A", "192.0.2.1", 5}}}
	append(&f.chunks, Chunk{at = 5, bytes = {1, 2, 3}})
	append(&f.activity.samples, Sample{1.5, 2, 3})
	f.cnames = {"b.example"}
	text := export_flows_json({f, f})
	root, problem := json.parse(transmute([]u8)text, .JSON, true)
	if !testing.expectf(t, problem == nil, "%v in %s", problem, text) do return
	testing.expect_value(t, len(root.(json.Array)), 2)
	first := root.(json.Array)[0].(json.Object)
	testing.expect_value(t, first["resolvedDomain"].(json.String), "valve.example.net")
	testing.expect_value(t, first["process"].(json.Object)["codeSigning"].(json.Object)["status"].(json.String), "adHoc")
	testing.expect_value(t, first["payloadChunks"].(json.Array)[0].(json.Object)["data"].(json.String), "AQID")
	testing.expect_value(t, len(first["anomalies"].(json.Array)), 2)
	testing.expect_value(t, first["tlsInfo"].(json.Object)["upstreamCert"].(json.Object)["subjectCommonName"].(json.String), "a\x00\u2028b")
	empty := export_flows_json({})
	testing.expect_value(t, empty, "[]")
}

@(test)
the_report_says_once_what_happened_twice :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	f := wine()
	text := export_findings_markdown({f, f}, 0)
	testing.expect(t, strings.has_prefix(text, "# What Ice noticed\n\nSaved on 1970-01-01T00:00:00Z.\n"))
	testing.expect_value(t, strings.count(text, "\n## "), 1)
	for part in ([]string{
		"\n## Wine 'Devel' to `valve.example.net:443`\n\n", "- Connections: 2\n", fmt.tprintf("- **%s.** ", words_reason(.Ad_Hoc)), " 500 KB out,5 KB in.\n",
		"- File: `/opt/wine/bin/wine`, Ad-Hoc Signed\n", "- SHA-256: `abcdef1234567890`\n", "- Started by: `zsh`, then `Terminal`\n", "- Network: `en0`\n",
	}) {
		testing.expectf(t, strings.contains(text, part), "%q in %s", part, text)
	}
	testing.expect(t, strings.has_suffix(export_findings_markdown({}, 0), "\nNothing in these connections.\n"))
}
