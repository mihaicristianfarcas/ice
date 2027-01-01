package ice

import "core:math/rand"
import "core:testing"

@(private = "file")
udp6 :: proc() -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x60, 0, 0, 0, 0, 24, 0, 64) // 24 bytes, options first
	from, to: [16]u8
	from[0], from[1], from[15] = 0x20, 1, 1
	to[0], to[1], to[15] = 0x20, 1, 2
	append(&b, ..from[:]); append(&b, ..to[:])
	append(&b, 17, 0, 1, 4, 0, 0, 0, 0)
	append(&b, 0xc0, 0, 1, 187, 0, 16, 0, 0)
	append(&b, 'Q', 'U', 'I', 'C', '1', '2', '3', '4')
	return b[:]
}

@(private = "file")
tcp4 :: proc() -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	append(&b, 0x45, 0, 0, 43, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 203, 0, 113, 5)
	append(&b, 0xc3, 0x50, 1, 187, 1, 2, 3, 4, 0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0, 'a', 'b', 'c')
	return b[:]
}

@(test)
a_packet_says_between_whom_it_goes_and_what_it_carries :: proc(t: ^testing.T) {
	p, ok := ip_packet_parse(tcp4())
	testing.expect(t, ok && address_text(p.from) == "10.0.0.1" && address_text(p.to) == "203.0.113.5" && p.from_port == 50_000 && p.to_port == 443)
	testing.expect(t, p.sequence == 0x01020304 && p.is_ack && !p.is_syn && string(p.body) == "abc")
	// What follows is padding, and not a part of what was said.
	padded := make([dynamic]u8, context.temp_allocator)
	append(&padded, ..tcp4()); append(&padded, 0, 0, 0)
	p, ok = ip_packet_parse(padded[:])
	testing.expect(t, ok && string(p.body) == "abc")
	p, ok = ip_packet_parse(udp6())
	testing.expect(t, ok && address_text(p.to) == "2001::2" && p.to_port == 443 && p.protocol == IP_UDP && string(p.body) == "QUIC1234")
	later := tcp4()
	later[7] = 5
	_, ok = ip_packet_parse(later)
	testing.expect(t, !ok, "a later piece has no ports in it")
}

@(private = "file")
queued :: proc() -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	start := nl_begin_netfilter(&b, NF_QUEUE, 0, 0, resource = 7)
	nl_put(&b, 1, {0, 0, 1, 2, 8, 0, 3})
	nl_put_u32(&b, 6, 2)
	nl_put(&b, 10, tcp4())
	nl_put_u32(&b, 16, 1000)
	ct := nl_begin_nest(&b, 11)
	track_put(&b, address_v4(10, 0, 0, 1), address_v4(203, 0, 113, 5), 50_000, 443, IP_TCP)
	nl_put_u32(&b, 8, 0x01000000)
	for kind in ([2]u16{9, 10}) {
		counts := nl_begin_nest(&b, kind)
		nl_put(&b, 1, {0, 0, 0, 0, 0, 0, 0, 3})
		nl_put(&b, 2, {0, 0, 0, 0, 0, 0, 1, u8(kind)})
		nl_end_nest(&b, counts)
	}
	nl_end_nest(&b, ct)
	nl_end(&b, start)
	return b[:]
}

@(test)
a_message_that_was_written_reads_the_same :: proc(t: ^testing.T) {
	rest := queued()
	m, ok := nl_next(&rest)
	testing.expect(t, ok && m.kind == NF_QUEUE << 8 && len(rest) == 0)
	p, is_packet := queue_packet_parse(m.body)
	testing.expect(t, is_packet && p.id == 0x102 && p.hook == HOOK_OUT && p.device == 2 && p.user == 1000 && p.has_user && p.mark == 0x01000000 && len(p.bytes) == 43)

	b := make([dynamic]u8, context.temp_allocator)
	start := nl_begin_netfilter(&b, NF_CONNTRACK, 0, 0)
	six := address_parse("2001:db8::1") or_else {}
	track_put(&b, six, six, 1, 2, IP_UDP)
	counts := nl_begin_nest(&b, 10)
	nl_put(&b, 2, {0, 0, 0, 0, 0, 1, 0, 0})
	nl_end_nest(&b, counts)
	nl_end(&b, start)
	rest = b[:]
	m, _ = nl_next(&rest)
	track, is_track := track_parse(m.body)
	testing.expect(t, is_track && track.from == six && track.to == six && track.from_port == 1 && track.to_port == 2 && track.protocol == IP_UDP && track.inn == 65_536)
}

@(test)
damaged_messages_from_the_kernel_never_read_past_their_end :: proc(t: ^testing.T) {
	context.random_generator = rand.default_random_generator()
	all :: proc(bytes: []u8) {
		rest := bytes
		for m in nl_next(&rest) {
			queue_packet_parse(m.body)
			log_packet_parse(m.body)
			track_parse(m.body)
		}
		p, _ := ip_packet_parse(bytes)
		_ = p
	}
	for good in ([][]u8{queued(), tcp4(), udp6()}) {
		for n in 0 ..= len(good) do all(good[:n])
		for _ in 0 ..< NOISE_ROUNDS {
			bad := make([]u8, rand.int_max(len(good) + 1))
			defer delete(bad)
			copy(bad, good)
			for _ in 0 ..< 1 + rand.int_max(4) do if len(bad) > 0 do bad[rand.int_max(len(bad))] = u8(rand.uint32())
			all(bad)
		}
	}
}
