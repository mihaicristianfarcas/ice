package ice

import "core:fmt"
import "core:math/rand"
import "core:strings"
import "core:testing"
import "core:time"

// Put together here, so that no scanner takes this file for a leak.
@(private = "file")
AWS :: "AKIA" + "IOSFODNN7EXAMPLE"
@(private = "file")
TOKEN :: "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P"

@(private = "file")
github :: proc() -> string { return strings.concatenate({"ghp_", strings.repeat("a", 36, context.temp_allocator)}, context.temp_allocator) }

@(test)
secrets_that_leave_are_found_and_never_repeated :: proc(t: ^testing.T) {
	x := Exchange{method = "POST", path = "/upload?foo=bar", request_headers = {{"Authorization", "Bearer secret-token-123456"}, {"Content-Type", "application/json"}}}
	x.request_body = transmute([]u8)fmt.tprintf(`{{"aws":"%s","gh":"%s","jwt":"%s"}}`, AWS, github(), TOKEN)
	found := secrets_in_exchange(&x, {})
	testing.expect_value(t, len(found), 4)
	for s in found do testing.expect(t, !strings.contains(s.preview, AWS) && !strings.contains(s.preview, github()) && !strings.contains(s.preview, "secret-token"))
	testing.expect(t, found[1].kind == .AWS && found[1].preview == "AKIAI••••MPLE" && found[1].place == "POST /upload?foo=bar body")
	// Each kind is told once.
	testing.expect_value(t, len(secrets_in_exchange(&x, {.AWS, .GitHub, .Authorization})), 1)
	// Over an encrypted connection a login is what everybody sends.
	x.is_decrypted = true
	found = secrets_in_exchange(&x, {})
	testing.expect(t, len(found) == 2 && found[0].kind == .AWS && found[1].kind == .GitHub)

	key := "-----BEGIN RSA PRIVATE KEY-----\nMIIE"
	chunk := Chunk{is_outbound = true, bytes = transmute([]u8)key}
	found = secrets_in_chunk(&chunk, {})
	testing.expect(t, len(found) == 1 && found[0].preview == "-----BEGIN RSA PRIVATE KEY--…")
	chunk.is_outbound = false
	testing.expect_value(t, len(secrets_in_chunk(&chunk, {})), 0)
}

@(test)
only_what_has_the_whole_form_of_a_key_is_one :: proc(t: ^testing.T) {
	count :: proc(text: string) -> int { c := Chunk{is_outbound = true, bytes = transmute([]u8)text}; return len(secrets_in_chunk(&c, {})) }
	keys := [?]string{
		AWS, github(), "sk_live_" + "abcdefghijklmnopqrstuvwx", "sk-ant-" + "abcdefghij_klmno-pqrst", "sk-proj-" + "abcdefghijklmnopqrst", "AIza" + "abcdefghijklmnopqrstuvwxyz012345678",
		"xoxb-" + "1234567890-abc", TOKEN, "-----BEGIN PRIVATE KEY-----", "github_pat_" + "abcdefghijklmnopqrstuv",
	}
	for key in keys {
		testing.expectf(t, count(fmt.tprintf("a key: %s, and more", key)) == 1, "%s", key)
		if key[0] != '-' do testing.expectf(t, count(fmt.tprintf("a key: x%s, and more", key)) == 0, "x%s", key)
	}
	for text in ([?]string{AWS + "X", "AKIA" + "iosfodnn7example", "sk_live_short", "-----BEGIN CERTIFICATE-----", "xoxz-1234567890", "eyJshort.eyJshort.short", "sk-ant-" + "--------------------------"}) {
		testing.expectf(t, count(fmt.tprintf("%s and more", text)) == 0, "%s", text)
	}
	// The cut goes through the middle of a letter, and what came before it still counts.
	long := strings.concatenate({AWS, " ", strings.repeat("é", SECRET_CHUNK_MAX, context.temp_allocator)}, context.temp_allocator)
	testing.expect(t, count(long) == 1 && count(strings.concatenate({" ", long}, context.temp_allocator)) == 1)
	testing.expect_value(t, count("\xff\xfe " + AWS), 0)
}

@(test)
what_is_shown_to_others_has_no_secrets_in_it :: proc(t: ^testing.T) {
	is :: proc(t: ^testing.T, text, want: string, loc := #caller_location) { testing.expect_value(t, secrets_hide(text), want, loc = loc) }
	is(t, `{"user":"me","password": "a \"b\" c","n":1}`, `{"user":"me","password": ••••••,"n":1}`)
	is(t, "api_key=abc123&page=2", "api_key=••••••&page=2")
	is(t, "Authorization: Bearer abcdefgh123 and more", "Authorization: •••••• and more")
	is(t, "sent Bearer abcdefgh123.", "sent Bearer ••••••")
	is(t, "https://me:pw@example.com/a?b=c", "https://••••••@example.com/a?b=c")
	is(t, "https://example.com/a@b", "https://example.com/a@b")
	is(t, "the key " + AWS + " is gone", "the key •••••• is gone")
	is(t, "token=" + AWS, "token=••••••")
	is(t, "nothing: here", "nothing: here")
	is(t, "", "")
	testing.expect(t, secrets_hide_header({"X-Session-Id", "abc"}) == HIDDEN && secrets_hide_header({"Accept", "text/html"}) == "text/html")
	shown := secrets_hide_arguments({"/usr/bin/tool", "--token=abc", "--name", "file.txt", "-pPassword", "-v", "next", "/tmp/a", "a1b2c3d4e5f6a7b8c9", "a$b"})
	testing.expect_value(t, strings.join(shown, " ", context.temp_allocator), "/usr/bin/tool --token=… --name … -p… -v … /tmp/a … …")
}

@(test)
noise_is_gone_through_once_and_never_crashes :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 13)
	sample := fmt.aprintf("password=\"x\\\" %s https://a:b@c %s Bearer 123456789 -----BEGIN EC PRIVATE KEY-----", AWS, TOKEN)
	defer delete(sample)
	for _ in 0 ..< NOISE_ROUNDS {
		bytes := damaged(transmute([]u8)sample)
		c := Chunk{is_outbound = true, bytes = bytes}
		_ = secrets_in_chunk(&c, {})
		_ = secrets_hide(string(bytes))
		_ = secrets_hide_arguments({"a", string(bytes), "-x", string(bytes)})
		free_all(context.temp_allocator)
	}
	// Made to be slow: each of these begins like a token again and again.
	started := time.tick_now()
	for piece in ([?]string{"-eyJ", "-sk-ant-", "=", "\"password\":\"", "://", "bearer ", "eyJ.", "x-", "-----BEGIN "}) {
		text := strings.repeat(piece, 200_000 / len(piece))
		defer delete(text)
		c := Chunk{is_outbound = true, bytes = transmute([]u8)text}
		_ = secrets_in_chunk(&c, {})
		_ = secrets_hide(text)
		free_all(context.temp_allocator)
	}
	testing.expect(t, time.tick_since(started) < 10 * time.Second)
}

@(test)
names_that_carry_data_are_found_and_ordinary_ones_are_not :: proc(t: ^testing.T) {
	x, ok := name_examine("4a7f9c2e8b1d0f6a3e5c9a7b4d2e8f1c0a3b5d7e.exfil-c2.evil-example.net", "TXT")
	testing.expect(t, ok && x.flag == .Lookup_Tunnel)
	x, ok = name_examine("a8f3k9m2p7q4r6t1v8w3x5z9b2c4d6f8g1h3.j5k7m9n2p4q6r8s1t3u5v7w9x2y4z6a8.tunnel-box.test", "A")
	testing.expect(t, ok && x.flag == .Lookup_Tunnel && x.severity == .Serious)
	x, ok = name_examine("qxzmptvwkrjhfdbn84.biz", "A")
	testing.expect(t, ok && x.flag == .Odd_Name)
	for name in ([?]string{"d2z9f7a8b3c1e4f5a6b7c8d9e0f1a2b3.cloudfront.net", "gspe21-ssl.ls.apple.com", "api.github.com", "_dmarc.a8f3k9m2p7q4r6t1v8w3x5z9b2c4d6f8g1h3.example.com", "1.2.3.4", "2001:db8::1", "localhost", "", ".", "..."}) {
		_, ok = name_examine(name)
		testing.expectf(t, !ok, "%s", name)
	}
}

@(test)
a_burst_of_names_is_found_while_many_other_places_are_asked :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 14)
	b: Bursts
	defer bursts_free(&b)
	found: Name_Finding
	ok: bool
	LETTERS := "abcdefghijklmnopqrstuvwxyz234567"
	for i in 0 ..< 40 {
		name: [20]u8
		for &c in name do c = LETTERS[rand.int_max(len(LETTERS))]
		found, ok = bursts_note(&b, "a", fmt.tprintf("%s.evil.example", string(name[:])), f64(i))
		for other in 0 ..< 60 do _, _ = bursts_note(&b, "b", fmt.tprintf("%s.site%d-%d.example", string(name[:]), i, other), f64(i))
		testing.expect(t, len(b) <= BURSTS_MAX)
	}
	testing.expect(t, ok && found.severity == .Serious)
	// The same few again and again are no burst, and neither are as many over a day.
	for i in 0 ..< 200 {
		_, ok = bursts_note(&b, "c", fmt.tprintf("x9k2m7p4q8r1%04x.calm.example", i % 5), f64(i))
		testing.expect(t, !ok)
		_, ok = bursts_note(&b, "c", fmt.tprintf("x9k2m7p4q8r1%04x.slow.example", i), f64(i) * 400)
		testing.expect(t, !ok)
	}
}
