package ice

import "core:crypto/aes"
import "core:crypto/hkdf"
import "core:encoding/endian"

// The greeting of HTTP/3. The first packets of a QUIC connection are locked with a key that is made from a number they carry
// in the open (RFC 9001, and RFC 9369 for version 2), so everybody on the way can read them.

QUIC_V1 :: 0x0000_0001
QUIC_V2 :: 0x6b33_43cf
@(private = "file")
QUIC_HELLO_MAX :: 16 * 1024 // what a browser sends today is under 2 KB
@(private = "file")
QUIC_PACKETS_MAX :: 8 // in one datagram, one behind the other
@(private = "file")
QUIC_DATAGRAMS_MAX :: 64 // that are looked at before Ice gives up
@(private = "file")
QUIC_TAG :: 16

// Collects a greeting from the first datagrams of a connection. They can arrive in any order, and browsers cut the greeting
// into shuffled pieces on purpose. Starts empty. `quic_reader_free` frees what is in it.
Quic_Reader :: struct {
	message:   []u8,
	has:       []bool, // which bytes of it are here
	known:     int, // from the start, without a hole
	datagrams: int,
	is_done:   bool,
}

quic_reader_free :: proc(r: ^Quic_Reader) {
	delete(r.message)
	delete(r.has)
	r^ = {is_done = true}
}

// The caller owns the greeting (`wire_free` and `free`), which comes once. `wants_more`: another datagram can still bring what's
// missing.
quic_reader_feed :: proc(r: ^Quic_Reader, datagram: []u8) -> (hello: ^Hello, wants_more: bool) {
	if r.is_done do return
	r.datagrams += 1
	rest := datagram
	for _ in 0 ..< QUIC_PACKETS_MAX {
		plain, length := quic_open(rest)
		if length == 0 do break
		quic_collect(r, plain)
		rest = rest[length:]
	}
	defer if !wants_more do quic_reader_free(r)
	if r.message == nil do return
	for r.known < len(r.has) && r.has[r.known] do r.known += 1
	if r.known > 0 && r.message[0] != 1 do return
	if r.known >= 4 {
		length := 4 + int(r.message[1]) << 16 + int(r.message[2]) << 8 + int(r.message[3])
		if length > QUIC_HELLO_MAX do return
		if r.known >= length do return tls_hello_read(r.message[:length], false), false
	}
	return nil, r.datagrams < QUIC_DATAGRAMS_MAX
}

Quic_Keys :: struct { packet: [16]u8, nonce: [12]u8, header: [16]u8 }

quic_keys :: proc(version: u32, id: []u8) -> (k: Quic_Keys) {
	expand :: proc(secret: []u8, label: string, to: []u8) {
		info: [32]u8 // how long, the label with its length, and no context
		info[1], info[2] = u8(len(to)), u8(6 + len(label))
		copy(info[3:], "tls13 ")
		copy(info[9:], label)
		hkdf.expand(.SHA256, secret, info[:10 + len(label)], to)
	}
	SALT_1 := [20]u8{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	SALT_2 := [20]u8{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
	shared, secret: [32]u8
	hkdf.extract(.SHA256, version == QUIC_V1 ? SALT_1[:] : SALT_2[:], id, shared[:])
	expand(shared[:], "client in", secret[:])
	expand(secret[:], version == QUIC_V1 ? "quic key" : "quicv2 key", k.packet[:])
	expand(secret[:], version == QUIC_V1 ? "quic iv" : "quicv2 iv", k.nonce[:])
	expand(secret[:], version == QUIC_V1 ? "quic hp" : "quicv2 hp", k.header[:])
	return
}

// Hides the number of a packet, and shows it again.
@(private = "file")
quic_mask :: proc(k: ^Quic_Keys, sample: []u8) -> (mask: [16]u8) {
	ctx: aes.Context_ECB
	aes.init_ecb(&ctx, k.header[:])
	aes.encrypt_ecb(&ctx, mask[:], sample)
	aes.reset_ecb(&ctx)
	return
}

@(private = "file")
quic_nonce :: proc(k: ^Quic_Keys, number: u32) -> (nonce: [12]u8) {
	nonce = k.nonce
	for i in 0 ..< 4 do nonce[8 + i] ~= u8(number >> uint(24 - 8 * i))
	return
}

// Opens the first packet, when it's one that begins a connection. Its contents live until the end of the call from the outside.
// `length` is 0 when it can't be opened.
@(private = "file")
quic_open :: proc(b: []u8) -> (plain: []u8, length: int) {
	if len(b) < 32 || b[0] & 0xc0 != 0xc0 do return
	version, kind := endian.unchecked_get_u32be(b[1:]), b[0] >> 4 & 3
	if !(version == QUIC_V1 && kind == 0 || version == QUIC_V2 && kind == 1) do return
	at := 5
	to_size := int(b[at])
	if to_size > 20 || at + 1 + to_size >= len(b) do return
	id := b[at + 1:][:to_size]
	at += 1 + to_size
	from_size := int(b[at])
	if from_size > 20 || at + 1 + from_size >= len(b) do return
	at += 1 + from_size
	token, after_token, has_token := quic_number(b, at)
	if !has_token || token >= u64(len(b) - after_token) do return
	size, number_at, has_size := quic_number(b, after_token + int(token))
	if !has_size || size < 4 + 16 || size > u64(len(b) - number_at) do return

	keys := quic_keys(version, id)
	mask := quic_mask(&keys, b[number_at + 4:][:16])
	first := b[0] ~ mask[0] & 0x0f
	number_size := int(first & 3) + 1
	head_size, end := number_at + number_size, number_at + int(size)
	if head_size + QUIC_TAG > end do return
	head := make([]u8, head_size, context.temp_allocator)
	copy(head, b)
	head[0] = first
	number: u32
	for i in 0 ..< number_size {
		head[number_at + i] ~= mask[1 + i]
		number = number << 8 | u32(head[number_at + i])
	}
	nonce := quic_nonce(&keys, number)
	plain = make([]u8, end - QUIC_TAG - head_size, context.temp_allocator)
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.packet[:])
	defer aes.reset_gcm(&ctx)
	if !aes.open_gcm(&ctx, plain, nonce[:], head, b[head_size:end - QUIC_TAG], b[end - QUIC_TAG:end]) do return nil, 0
	return plain, end
}

// Puts the pieces of the greeting where they belong.
@(private = "file")
quic_collect :: proc(r: ^Quic_Reader, plain: []u8) {
	for at := 0; at < len(plain); {
		kind := plain[at]
		at += 1
		switch kind {
		case 0, 1: // nothing, and a ping
		case 2, 3: // what has arrived: four numbers, the third says how many pairs follow, and then maybe three more
			left := 4
			for i := 0; i < left; i += 1 {
				n, next, ok := quic_number(plain, at)
				if !ok do return
				if i == 2 do left += int(min(n, 1_024)) * 2 + (kind == 3 ? 3 : 0)
				at = next
			}
		case 6:
			offset, after_offset, has_offset := quic_number(plain, at)
			if !has_offset do return
			size, start, has_size := quic_number(plain, after_offset)
			if !has_size || size > u64(len(plain) - start) do return
			at = start + int(size)
			if offset + size > QUIC_HELLO_MAX do continue
			if r.message == nil do r.message, r.has = make([]u8, QUIC_HELLO_MAX), make([]bool, QUIC_HELLO_MAX)
			for b, i in plain[start:at] do if !r.has[int(offset) + i] do r.message[int(offset) + i], r.has[int(offset) + i] = b, true
		case: return
		}
	}
}

// Its first two bits say how many bytes a number takes.
@(private = "file")
quic_number :: proc(b: []u8, at: int) -> (n: u64, next: int, ok: bool) {
	if at >= len(b) do return
	size := 1 << (b[at] >> 6)
	if at + size > len(b) do return
	n = u64(b[at] & 0x3f)
	for c in b[at + 1:at + size] do n = n << 8 | u64(c)
	return n, at + size, true
}

@(private = "file")
quic_number_put :: proc(to: ^[dynamic]u8, n: int) {
	if n >= 64 do append(to, 0x40 | u8(n >> 8), u8(n))
	else do append(to, u8(n))
}

// The packet a client begins with, for tests: `message` is a greeting or a piece of one, which begins at `offset`. The caller
// owns it. At most 16 KB.
quic_initial_make :: proc(id, message: []u8, offset := 0, number: u16 = 0, is_v2 := false) -> []u8 {
	assert(len(id) <= 20 && offset < QUIC_HELLO_MAX && len(message) < QUIC_HELLO_MAX - 64)
	plain := make([dynamic]u8, context.temp_allocator)
	append(&plain, 6)
	quic_number_put(&plain, offset)
	quic_number_put(&plain, len(message))
	append(&plain, ..message)
	for len(plain) < 32 do append(&plain, 0)

	version: u32 = is_v2 ? QUIC_V2 : QUIC_V1
	b := make([dynamic]u8)
	append(&b, is_v2 ? 0xd1 : 0xc1, u8(version >> 24), u8(version >> 16), u8(version >> 8), u8(version), u8(len(id)))
	append(&b, ..id)
	append(&b, 0, 0)
	quic_number_put(&b, 2 + len(plain) + QUIC_TAG)
	number_at := len(b)
	append(&b, u8(number >> 8), u8(number))
	head_size := len(b)
	resize(&b, head_size + len(plain) + QUIC_TAG)
	keys := quic_keys(version, id)
	nonce := quic_nonce(&keys, u32(number))
	ctx: aes.Context_GCM
	aes.init_gcm(&ctx, keys.packet[:])
	defer aes.reset_gcm(&ctx)
	aes.seal_gcm(&ctx, b[head_size:][:len(plain)], b[head_size + len(plain):], nonce[:], b[:head_size], plain[:])
	mask := quic_mask(&keys, b[number_at + 4:][:16])
	b[0] ~= mask[0] & 0x0f
	b[number_at] ~= mask[1]
	b[number_at + 1] ~= mask[2]
	shrink(&b)
	return b[:]
}
