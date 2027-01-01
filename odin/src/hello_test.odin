package ice

import "core:encoding/hex"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"

// The message of a greeting without a record around it. `padding` makes it as long as one with keys against quantum computers.
hello_message :: proc(name: string, padding := 0) -> []u8 {
	put :: proc(to: ^[dynamic]u8, n: int) { append(to, u8(n >> 8), u8(n)) }
	more := make([dynamic]u8, context.temp_allocator)
	if padding > 0 {
		put(&more, 0x33)
		put(&more, padding)
		for _ in 0 ..< padding do append(&more, 0xab)
	}
	for n in ([]int{0, len(name) + 5, len(name) + 3}) do put(&more, n)
	append(&more, 0)
	put(&more, len(name))
	append(&more, ..transmute([]u8)name)
	append(&more, 0, 16, 0, 5, 0, 3, 2, 'h', '2')
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 1, 0, 0, 0, 3, 3)
	for _ in 0 ..< 32 do append(&b, 7)
	append(&b, 0, 0, 4, 0x13, 1, 0x13, 2, 1, 0)
	put(&b, len(more))
	append(&b, ..more[:])
	b[1], b[2], b[3] = u8((len(b) - 4) >> 16), u8((len(b) - 4) >> 8), u8(len(b) - 4)
	return b[:]
}

// The same in records of at most `size` bytes.
hello_records :: proc(message: []u8, size := 16_384) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	for rest := message; len(rest) > 0; {
		n := min(size, len(rest))
		append(&b, 22, 3, 1, u8(n >> 8), u8(n))
		append(&b, ..rest[:n])
		rest = rest[n:]
	}
	return b[:]
}

@(private = "file")
from_hex :: proc(text: string) -> []u8 {
	b, ok := hex.decode(transmute([]u8)text, context.temp_allocator)
	assert(ok)
	return b
}

@(private = "file")
hello_free :: proc(h: ^Hello) {
	if h == nil do return
	wire_free(h)
	free(h)
}

// ── TLS ──

// What OpenSSL sends. The fingerprint was worked out by another program.
@(private = "file")
REAL_HELLO :: "16030100980100009403039d5b2eef5e35722c0d9deffb9eb6e8ddb926de224e024c0dc9567ef1a5ea65fe00000ac030c02cc02fc02b00ff0100006100000015001300001073686f702e6578616d706c652e636f6d000b00020100000a00080006001d0017001800230000000d001c001a06010603efef0501050304010403eeeeeded03010303020102030010000e000c02683208687474702f312e31"

@(test)
a_greeting_says_the_name_the_protocols_and_the_kind_of_program :: proc(t: ^testing.T) {
	b := from_hex(REAL_HELLO)
	testing.expect(t, tls_looks_like_hello(b))
	h, wants_more := tls_hello_parse(b)
	defer hello_free(h)
	if !testing.expect(t, h != nil && !wants_more) do return
	testing.expect_value(t, h.name, "shop.example.com")
	testing.expect(t, slice.equal(h.protocols, []string{"h2", "http/1.1"}))
	testing.expect_value(t, h.version, "TLS 1.2")
	testing.expect_value(t, h.ciphers, 5)
	testing.expect_value(t, h.ja4, "t12d0506h2_9fb2f9c2e5cc_8373daf1dfd8")
}

@(test)
numbers_that_mean_nothing_dont_count :: proc(t: ^testing.T) {
	// As browsers send it: 0x0a0a among the ciphers, the extensions and the versions, and TLS 1.3 only in an extension.
	body := from_hex("0100000003030707070707070707070707070707070707070707070707070707070707070707" + "00" + "000a0a0a130113021303c02f" + "0100" + "0017" + "1a1a0000" + "002b0007061a1a03040303" + "0010000403")
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, ..body[:len(body) - 5])
	append(&b, 0, 16, 0, 0)
	b[3] = u8(len(b) - 4)
	b[len(b) - 20] = 19
	h, _ := tls_hello_parse(hello_records(b[:]))
	defer hello_free(h)
	if !testing.expect(t, h != nil) do return
	testing.expect_value(t, h.version, "TLS 1.3")
	testing.expect_value(t, h.ciphers, 4)
	testing.expectf(t, strings.has_prefix(h.ja4, "t13i040200_"), "%s", h.ja4)
	testing.expect_value(t, h.name, "")
}

@(test)
a_greeting_cut_into_records_is_put_together :: proc(t: ^testing.T) {
	message := hello_message("shop.example", 1_500)
	for size in ([]int{1, 3, 100, 1_000, 16_384}) {
		b := hello_records(message, size)
		h, wants_more := tls_hello_parse(b)
		testing.expectf(t, h != nil && !wants_more && h.name == "shop.example" && h.version == "TLS 1.2", "in records of %d", size)
		hello_free(h)
	}
	b := hello_records(message, 700)
	for n in 0 ..< len(b) {
		h, wants_more := tls_hello_parse(b[:n])
		if !testing.expectf(t, h == nil && wants_more, "%d bytes are not all of it", n) do return
	}
}

@(test)
a_cut_off_greeting_still_says_what_it_can :: proc(t: ^testing.T) {
	b := hello_records(hello_message("shop.example"))
	h, _ := tls_hello_parse(b[:len(b) - 5], true)
	defer hello_free(h)
	if !testing.expect(t, h != nil) do return
	testing.expect_value(t, h.name, "shop.example")
	testing.expect_value(t, h.ja4, "")
	early, _ := tls_hello_parse(b[:30], true)
	defer hello_free(early)
	testing.expect(t, early != nil && early.name == "")
}

@(test)
what_isnt_a_greeting_isnt_waited_for :: proc(t: ^testing.T) {
	no := [][]u8{
		transmute([]u8)string("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		{22, 22, 22, 22, 22, 22, 22},
		{22, 3, 1, 0, 0},
		{22, 3, 1, 0, 4, 2, 0, 0, 0},
		{22, 3, 1, 0, 6, 1, 0, 0, 2, 3, 3},
	}
	for b in no {
		h, wants_more := tls_hello_parse(b)
		testing.expectf(t, h == nil && !wants_more, "%v", b)
		hello_free(h)
	}
	bad := make([]u8, 40, context.temp_allocator)
	slice.fill(bad, 0xff)
	h, _ := tls_hello_parse(slice.concatenate([][]u8{{22, 3, 1, 0, 44, 1, 0, 0, 40}, bad}, context.temp_allocator))
	testing.expect(t, h == nil)
	// Somebody who announces megabytes gets no memory for them.
	huge := hello_message("shop.example", 65_000)
	huge[1] = 0x7f
	late, wants_more := tls_hello_parse(hello_records(slice.concatenate([][]u8{huge, make([]u8, 5_000, context.temp_allocator)}, context.temp_allocator)))
	defer hello_free(late)
	testing.expect(t, late != nil && !wants_more && late.ja4 == "")
}

// ── QUIC ──

// Written by another program: the message for quic.example, with its second half before the first, behind an acknowledgement
// and a ping, once in each version.
@(private = "file")
QUIC_1 :: "c200000001088394c8f03e51570802616203746f6b4081495a8571d5b4897dd6689f54e95211fa65713eb3f201e07c8cced5c2f176b3c7b2267374565a1df6f6224a9dcbb979261ad7c21e16b077b7e93e7bb0481188a643a3b75e4b80177c4182db8808708cb05599c3d99750ea1ae905cfbafcbe7b62092c7dcc02806b28e9fbb5d8601437c83732d458500a52ca42f116b19d7a052f6d"
@(private = "file")
QUIC_2 :: "d36b3343cf088394c8f03e51570802616203746f6b408190ffe313640cc8e96c47e176847ffdd39a54da279ebefc170fa31989f2b05e694ced0e1970f7e461fdc64b32c357292e1574d331c6d8d3aeb9e1f5d2e7a7f681b0633ca0a07aaa636b84cb580ff2b3ad2ef4edd765f63b513caa62e5a8d4c5214d5b3c64e3ebf9be2a860bf832edf28fda85c9b2ff19670bd41fe8af47e7c85019"

@(test)
the_keys_are_the_ones_in_the_standards :: proc(t: ^testing.T) {
	id := from_hex("8394c8f03e515708")
	one, two := quic_keys(QUIC_V1, id), quic_keys(QUIC_V2, id)
	// RFC 9001, A.1, and RFC 9369, A.1.
	testing.expect_value(t, string(hex.encode(one.packet[:], context.temp_allocator)), "1f369613dd76d5467730efcbe3b1a22d")
	testing.expect_value(t, string(hex.encode(one.nonce[:], context.temp_allocator)), "fa044b2f42a3fd3b46fb255c")
	testing.expect_value(t, string(hex.encode(one.header[:], context.temp_allocator)), "9f50449e04a0e810283a1e9933adedd2")
	testing.expect_value(t, string(hex.encode(two.packet[:], context.temp_allocator)), "8b1a0bc121284290a29e0971b5cd045d")
	testing.expect_value(t, string(hex.encode(two.nonce[:], context.temp_allocator)), "91f73e2351d8fa91660e909f")
	testing.expect_value(t, string(hex.encode(two.header[:], context.temp_allocator)), "45b95e15235d6f45a6b19cbcb0294ba9")
}

@(test)
the_greeting_of_http3_is_read_in_both_versions :: proc(t: ^testing.T) {
	for text in ([]string{QUIC_1, QUIC_2}) {
		r: Quic_Reader
		defer quic_reader_free(&r)
		h, wants_more := quic_reader_feed(&r, from_hex(text))
		defer hello_free(h)
		if !testing.expect(t, h != nil && !wants_more) do return
		testing.expect(t, h.name == "quic.example" && h.version == "TLS 1.3" && len(h.protocols) == 1 && h.protocols[0] == "h3")
	}
}

@(test)
a_greeting_over_quic_is_put_together_from_two_datagrams_in_either_order :: proc(t: ^testing.T) {
	message := hello_message("video.example", 1_300)
	id := []u8{1, 2, 3, 4, 5, 6, 7, 8}
	half := 900
	for is_v2 in ([]bool{false, true}) do for is_turned in ([]bool{false, true}) {
		a, b := quic_initial_make(id, message[:half], 0, 0, is_v2), quic_initial_make(id, message[half:], half, 1, is_v2)
		defer { delete(a); delete(b) }
		r: Quic_Reader
		defer quic_reader_free(&r)
		h, wants_more := quic_reader_feed(&r, is_turned ? b : a)
		testing.expect(t, h == nil && wants_more)
		h, wants_more = quic_reader_feed(&r, {0x40, 1, 2, 3}) // something else in between
		testing.expect(t, h == nil && wants_more)
		h, wants_more = quic_reader_feed(&r, is_turned ? a : b)
		testing.expect(t, h != nil && !wants_more && h.name == "video.example")
		hello_free(h)
		h, wants_more = quic_reader_feed(&r, a)
		testing.expect(t, h == nil && !wants_more, "it comes once")
	}
	r: Quic_Reader
	h, wants_more := quic_reader_feed(&r, {0x40, 1, 2, 3})
	testing.expect(t, h == nil && !wants_more)
	// Both packets in one datagram.
	a, b := quic_initial_make(id, message[:half], 0, 0), quic_initial_make(id, message[half:], half, 1)
	defer { delete(a); delete(b) }
	both: Quic_Reader
	h, _ = quic_reader_feed(&both, slice.concatenate([][]u8{a, b}, context.temp_allocator))
	testing.expect(t, h != nil && h.name == "video.example")
	hello_free(h)
}

@(test)
one_changed_byte_and_the_packet_stays_shut :: proc(t: ^testing.T) {
	b := quic_initial_make({1, 2, 3, 4}, hello_message("a.example"))
	defer delete(b)
	for i in 0 ..< len(b) {
		b[i] ~= 1
		r: Quic_Reader
		h, wants_more := quic_reader_feed(&r, b)
		testing.expect(t, h == nil && !wants_more)
		b[i] ~= 1
	}
}

// ── DNS ──

@(private = "file")
question_free :: proc(q: ^Name_Question) {
	if q == nil do return
	wire_free(q)
	free(q)
}

// For cloudflare.com, type HTTPS: one service with hints, and one that sends on to another name.
@(private = "file")
HTTPS_ANSWER := []u8{
	0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0,
	10, 'c', 'l', 'o', 'u', 'd', 'f', 'l', 'a', 'r', 'e', 3, 'c', 'o', 'm', 0, 0, 65, 0, 1,
	0xc0, 12, 0, 65, 0, 1, 0, 0, 1, 0x2c, 0, 45,
	0, 1, 0, 0, 1, 0, 6, 2, 'h', '3', 2, 'h', '2', 0, 4, 0, 8, 104, 16, 132, 229, 104, 16, 133, 229,
	0, 6, 0, 16, 0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0x10, 0x84, 0xe5,
	0xc0, 12, 0, 65, 0, 1, 0, 0, 1, 0x2c, 0, 27,
	0, 0, 7, 'm', 'e', 't', 'r', 'i', 'c', 's', 11, 'd', 'o', 'u', 'b', 'l', 'e', 'c', 'l', 'i', 'c', 'k', 3, 'n', 'e', 't', 0,
}

@(test)
services_and_their_hints_are_read :: proc(t: ^testing.T) {
	q := dns_parse(HTTPS_ANSWER)
	defer question_free(q)
	if !testing.expect(t, q != nil && len(q.answers) == 2) do return
	testing.expect(t, q.name == "cloudflare.com" && q.kind == "HTTPS" && q.is_response && q.id == 0xabcd)
	testing.expect_value(t, q.answers[0].value, "priority=1 target=. alpn=h3,h2 ipv4hint=104.16.132.229,104.16.133.229 ipv6hint=2606:4700::6810:84e5")
	testing.expect_value(t, q.answers[1].value, "priority=0 target=metrics.doubleclick.net")
	testing.expect_value(t, q.answers[0].ttl, 300)

	framed := slice.concatenate([][]u8{{0, u8(len(HTTPS_ANSWER))}, HTTPS_ANSWER}, context.temp_allocator)
	over_tcp := dns_parse(framed, true)
	defer question_free(over_tcp)
	testing.expect(t, over_tcp != nil && len(over_tcp.answers) == 2)
	testing.expect(t, dns_parse(framed[:len(framed) - 1], true) == nil, "not all of it is here")

	addresses := make([dynamic]Address, context.temp_allocator)
	for a in q.answers do dns_addresses(a, &addresses)
	if !testing.expect_value(t, len(addresses), 3) do return
	for text, i in ([]string{"104.16.132.229", "104.16.133.229", "2606:4700::6810:84e5"}) do testing.expect_value(t, address_text(addresses[i]), text)
	testing.expect(t, dns_alias(q.answers[0]) == "" && dns_alias(q.answers[1]) == "metrics.doubleclick.net")
}

@(test)
every_kind_of_answer_has_its_words :: proc(t: ^testing.T) {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0, 1, 0x81, 0x80, 0, 1, 0, 6, 0, 0, 0, 0, 1, 'a', 0, 0, 16, 0, 1)
	put :: proc(b: ^[dynamic]u8, kind: u8, data: ..u8) {
		append(b, 0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 9, 0, u8(len(data)))
		append(b, ..data)
	}
	put(&b, 16, 5, 'h', 'e', 'l', 'l', 'o', 2, 'y', 'o')
	put(&b, 2, 2, 'n', 's', 0xc0, 12)
	put(&b, 15, 0, 10, 0xc0, 12)
	put(&b, 99, 1, 2, 3)
	put(&b, 1, 1, 2, 3) // an address is four bytes
	put(&b, 65, 0, 1, 3, 'a', ' ', ',', 0) // a name that pretends to be more than one
	q := dns_parse(b[:])
	defer question_free(q)
	if !testing.expect(t, q != nil && len(q.answers) == 6) do return
	wanted := [?][2]string{{"TXT", "hello yo"}, {"NS", "ns.a"}, {"MX", "4 bytes"}, {"TYPE99", "3 bytes"}, {"A", "3 bytes"}, {"HTTPS", "priority=1 target=a??"}}
	for a, i in q.answers do testing.expectf(t, a.kind == wanted[i][0] && a.value == wanted[i][1], "%s %s", a.kind, a.value)
}

// ── Noise ──

@(test)
damaged_greetings_and_lookups_never_break_a_parser :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise_seeded(&state, 11)
	id := []u8{1, 2, 3, 4, 5, 6, 7, 8}
	quic := quic_initial_make(id, hello_message("quic.example"))
	defer delete(quic)
	hellos := [][]u8{slice.clone(from_hex(REAL_HELLO)), slice.clone(hello_records(hello_message("shop.example"), 20))}
	defer for h in hellos do delete(h)
	message := slice.clone(hello_message("inside.example"))
	defer delete(message)
	lookups := [][]u8{HTTPS_ANSWER, {0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0xc0, 12, 0, 5, 0, 1, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12}}
	for round in 0 ..< NOISE_ROUNDS {
		b := damage(hellos)
		h, _ := tls_hello_parse(b, round % 2 == 0)
		hello_free(h)
		q := dns_parse(damage(lookups), round % 8 == 0)
		if q != nil do for a in q.answers {
			addresses := make([dynamic]Address, context.temp_allocator)
			dns_addresses(a, &addresses)
			dns_alias(a)
		}
		question_free(q)
		if round % 8 == 0 {
			// Damaged on the outside, it stays shut. Damaged inside, somebody meant it.
			r: Quic_Reader
			first, _ := quic_reader_feed(&r, damage({quic}))
			hello_free(first)
			inside := quic_initial_make(id, damage({message}), rand.int_max(3), u16(round))
			for _ in 0 ..< 3 {
				again, _ := quic_reader_feed(&r, inside)
				hello_free(again)
			}
			delete(inside)
			quic_reader_free(&r)
		}
		free_all(context.temp_allocator)
	}
}
