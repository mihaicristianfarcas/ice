package ice

import "base:runtime"
import "core:crypto"
import "core:crypto/ecdsa"
import "core:crypto/hash"
import "core:crypto/x509"
import "core:encoding/asn1"
import "core:encoding/base64"
import "core:strings"
import "core:time"

// Ice's own certificate authority. It is made on this computer, for this reader alone, and its key never leaves it. Whoever
// has the key can pose as any site to this computer.
//
// The Mac app keeps the key in the keychain. This one keeps it in a file that only the reader can open, and that Windows
// encrypts for them as well.
//
// Every `problem` here is a sentence for the reader, and "" when there is none. It lives in the temporary memory.

Authority :: struct { certificate, key: []u8 } // DER, and PKCS #8

AUTHORITY_NAME :: "Ice Local Inspection CA"
AUTHORITY_ORGANIZATION :: "Ice Network Observability"
AUTHORITY_LIFETIME :: 10 * 365 * 86_400
LEAF_LIFETIME :: 30 * 86_400
@(private = "file")
AUTHORITY_FILE :: "authority"
@(private = "file")
AUTHORITY_FILE_MAX :: 64 * 1024
@(private = "file")
POINT :: 65 // an uncompressed point of P-256
@(private = "file")
KEY :: 32

authority_make :: proc() -> (authority: Authority, problem: string) {
	key: ecdsa.Private_Key
	defer ecdsa.private_key_clear(&key)
	if !ecdsa.private_key_generate(&key, .SECP256R1) do return {}, "This system gives Ice no random numbers, so it can’t make a key."
	signer := Authority_Signer{key = key}
	defer authority_signer_clear(&signer)
	point: [POINT]u8
	ecdsa.private_key_public_bytes(&key, point[:])
	signer.key_id = key_id_of(point[:])
	now := now_moment()
	authority.certificate = certificate_make(&signer, AUTHORITY_NAME, "", point[:], now - 3_600, now + AUTHORITY_LIFETIME, context.allocator)
	authority.key = key_write(&key, context.allocator)
	if authority.certificate == nil || authority.key == nil {
		authority_free(&authority)
		return {}, "Ice couldn’t make its certificate."
	}
	return
}

authority_free :: proc(authority: ^Authority) {
	crypto.zero_explicit(raw_data(authority.key), len(authority.key))
	delete(authority.key)
	delete(authority.certificate)
	authority^ = {}
}

// Not found and no `problem`: there is none, so the caller may make one. With a `problem` there may well be one that the
// system trusts, and a new one in its place would end reading without a word, and for good.
authority_load :: proc(folder: string) -> (authority: Authority, ok: bool, problem: string) {
	bytes, is_there, is_read := private_file_read(authority_path(folder), AUTHORITY_FILE_MAX)
	defer private_bytes_free(bytes)
	if !is_there do return
	if !is_read do return {}, false, "Ice can’t read the key of its certificate right now."
	authority, ok = wire_take(Authority, bytes)
	if ok {
		signer: Authority_Signer
		signer, ok = authority_signer(authority)
		authority_signer_clear(&signer)
	}
	if ok do return
	authority_free(&authority)
	return {}, false, "The key of Ice’s certificate is damaged."
}

authority_save :: proc(folder: string, authority: Authority) -> (problem: string) {
	bytes := make([dynamic]u8, 0, 4 * 1024) // large enough, so that no copy of the key is left behind by growing
	defer private_bytes_free(bytes[:])
	wire_put(&bytes, authority)
	if !private_file_write(authority_path(folder), bytes[:]) do return "Ice couldn’t keep the key of its certificate."
	return ""
}

// Writes zeros over the key and takes the file away. That is a try and not a promise: the disk may keep the old blocks, and so
// may a backup.
authority_forget :: proc(folder: string) { private_file_wipe(authority_path(folder)) }

@(private = "file")
authority_path :: proc(folder: string) -> string { return strings.concatenate({folder, "/", AUTHORITY_FILE}, context.temp_allocator) }

private_bytes_free :: proc(bytes: []u8) {
	crypto.zero_explicit(raw_data(bytes), len(bytes))
	delete(bytes)
}

// "AB:CD:…", as every system shows it.
authority_fingerprint :: proc(authority: Authority, allocator := context.temp_allocator) -> string {
	if len(authority.certificate) == 0 do return ""
	sum: [32]u8
	hash.hash(.SHA256, authority.certificate, sum[:])
	hex := "0123456789ABCDEF"
	b := strings.builder_make(allocator)
	for v, i in sum {
		if i > 0 do strings.write_byte(&b, ':')
		strings.write_byte(&b, hex[v >> 4])
		strings.write_byte(&b, hex[v & 15])
	}
	return strings.to_string(b)
}

authority_pem :: proc(certificate: []u8, allocator := context.allocator) -> string { return pem(certificate, "CERTIFICATE", allocator) }

// What OpenSSL and p11-kit call a trusted certificate: the certificate, and after it what it is good for. Here that is one
// thing, telling who a website is (1.3.6.1.5.5.7.3.1).
authority_pem_for_websites :: proc(certificate: []u8, allocator := context.allocator) -> string {
	purposes := [?]u8{0x30, 12, 0x30, 10, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1}
	both := make([]u8, len(certificate) + len(purposes), context.temp_allocator)
	copy(both, certificate)
	copy(both[len(certificate):], purposes[:])
	return pem(both, "TRUSTED CERTIFICATE", allocator)
}

@(private = "file")
pem :: proc(der: []u8, label: string, allocator := context.allocator) -> string {
	rest, _ := base64.encode(der, allocator = context.temp_allocator)
	b := strings.builder_make(allocator)
	for part in ([?]string{"-----BEGIN ", label, "-----\n"}) do strings.write_string(&b, part)
	for len(rest) > 0 {
		n := min(64, len(rest))
		strings.write_string(&b, rest[:n])
		strings.write_byte(&b, '\n')
		rest = rest[n:]
	}
	for part in ([?]string{"-----END ", label, "-----\n"}) do strings.write_string(&b, part)
	return strings.to_string(b)
}

// ── Certificates for sites ──

// The authority with its key ready to use.
Authority_Signer :: struct {
	key:        ecdsa.Private_Key,
	key_id:     [20]u8,
	leaf_key:   ecdsa.Private_Key, // one for all sites. It is never written down
	leaf_point: [POINT]u8,
}

// Not ok when the key is damaged, or isn't the one of the certificate.
authority_signer :: proc(authority: Authority) -> (s: Authority_Signer, ok: bool) {
	defer if !ok do authority_signer_clear(&s)
	key_read(&s.key, authority.key) or_return
	point: [POINT]u8
	ecdsa.private_key_public_bytes(&s.key, point[:])
	certificate, err := x509.parse(authority.certificate, context.temp_allocator)
	if err != .None || !certificate.is_ca || string(certificate.ec_point) != string(point[:]) do return
	s.key_id = key_id_of(point[:])
	if !ecdsa.private_key_generate(&s.leaf_key, .SECP256R1) do return
	ecdsa.private_key_public_bytes(&s.leaf_key, s.leaf_point[:])
	return s, true
}

authority_signer_clear :: proc(s: ^Authority_Signer) { crypto.zero_explicit(s, size_of(s^)) }

// A certificate for this name or address, or nil. Names are lower case already, see `tls_name_of`.
authority_leaf :: proc(s: ^Authority_Signer, name: string, now: Moment, allocator := context.allocator) -> []u8 {
	// Clocks differ, and a certificate from the future is refused.
	return certificate_make(s, "", name, s.leaf_point[:], now - 86_400, now + LEAF_LIFETIME, allocator)
}

authority_leaf_key :: proc(s: ^Authority_Signer, allocator := context.allocator) -> []u8 { return key_write(&s.leaf_key, allocator) }

// `authority` is the name of a certificate that vouches for others, `site` that of one that doesn't. nil when it can't be made.
@(private = "file")
certificate_make :: proc(s: ^Authority_Signer, authority, site: string, point: []u8, from, to: Moment, allocator: runtime.Allocator) -> []u8 {
	is_authority := authority != ""
	serial: [16]u8
	crypto.rand_bytes(serial[:])
	// Positive, and never shorter than it looks.
	serial[0] &= 0x7f
	if serial[0] == 0 do serial[0] = 1

	parts := make([dynamic][]u8, context.temp_allocator)
	add :: proc(parts: ^[dynamic][]u8, der: []u8, err: x509.Error) -> bool { append(parts, der); return err == .None }
	is_fine := add(&parts, x509.marshal_ext_basic_constraints(is_authority, -1, true, context.temp_allocator))
	is_fine &= add(&parts, x509.marshal_ext_key_usage(is_authority ? {.Key_Cert_Sign, .CRL_Sign} : {.Digital_Signature}, true, context.temp_allocator))
	own := key_id_of(point)
	is_fine &= add(&parts, extension({0x55, 0x1d, 14}, asn1.octet_string(own[:])))
	if !is_authority {
		is_fine &= add(&parts, extension({0x55, 0x1d, 35}, asn1.sequence({asn1.context_primitive(0, s.key_id[:])})))
		is_fine &= add(&parts, x509.marshal_ext_ext_key_usage({.Server_Auth}, false, context.temp_allocator))
		if a, is_address := address_parse(site); is_address {
			is_fine &= add(&parts, x509.marshal_ext_san(nil, {a.bytes[:a.is_v6 ? 16 : 4]}, false, context.temp_allocator))
		} else {
			is_fine &= add(&parts, x509.marshal_ext_san({site}, nil, false, context.temp_allocator))
		}
	}
	if !is_fine do return nil

	issuer := [?]x509.DN_Attribute{{type = .Organization, value = AUTHORITY_ORGANIZATION}, {type = .Common_Name, value = AUTHORITY_NAME}}
	// A common name has 64 characters at most. Apps look at the list of names, which has no such limit.
	subject := [?]x509.DN_Attribute{{type = .Common_Name, value = len(site) <= 64 ? site : "Ice"}}
	tbs, err := x509.marshal_tbs_certificate({
		serial = serial[:],
		signature_algorithm = .ECDSA_SHA256,
		issuer = issuer[:],
		subject = is_authority ? issuer[:] : subject[:],
		not_before = time.unix(i64(from), 0),
		not_after = time.unix(i64(to), 0),
		public_key = {algorithm = .ECDSA_P256, ec_point = point},
		extensions = parts[:],
	}, context.temp_allocator)
	if err != .None do return nil
	signature, is_signed := ecdsa.sign_asn1(&s.key, .SHA256, tbs, context.temp_allocator)
	if !is_signed do return nil
	der, err2 := x509.marshal_certificate(tbs, .ECDSA_SHA256, signature, allocator)
	return err2 == .None ? der : nil
}

@(private = "file")
extension :: proc(id: []u8, value: asn1.Value) -> ([]u8, x509.Error) {
	der, err := asn1.marshal(asn1.sequence({asn1.object_identifier(id), asn1.octet_string_wrap({value})}), context.temp_allocator)
	return der, err == .None ? .None : .Allocation_Failed
}

@(private = "file")
key_id_of :: proc(point: []u8) -> (id: [20]u8) {
	sum: [32]u8
	hash.hash(.SHA256, point, sum[:])
	copy(id[:], sum[:])
	return
}

@(private = "file")
key_write :: proc(key: ^ecdsa.Private_Key, allocator: runtime.Allocator) -> []u8 {
	secret: [KEY]u8
	defer crypto.zero_explicit(&secret, size_of(secret))
	point: [POINT]u8
	ecdsa.private_key_bytes(key, secret[:])
	ecdsa.private_key_public_bytes(key, point[:])
	der, err := x509.marshal_pkcs8({algorithm = .ECDSA_P256, private = secret[:], public = point[:]}, allocator)
	return err == .None ? der : nil
}

// Only what `key_write` writes: PKCS #8 with a key for P-256 in it.
@(private = "file")
key_read :: proc(key: ^ecdsa.Private_Key, der: []u8) -> bool {
	whole, outer, kind, inner: asn1.Cursor
	err: asn1.Error
	asn1.cursor_init(&whole, der)
	outer, err = asn1.read_sequence(&whole)
	if err != .None || asn1.skip(&outer) != .None do return false
	kind, err = asn1.read_sequence(&outer)
	if err != .None || asn1.skip(&kind) != .None do return false
	curve, err2 := asn1.read_oid(&kind)
	if err2 != .None || string(curve) != "\x2a\x86\x48\xce\x3d\x03\x01\x07" do return false
	wrapped, err3 := asn1.read_octet_string(&outer)
	if err3 != .None do return false
	asn1.cursor_init(&whole, wrapped)
	inner, err = asn1.read_sequence(&whole)
	if err != .None || asn1.skip(&inner) != .None do return false
	secret, err4 := asn1.read_octet_string(&inner)
	return err4 == .None && len(secret) == KEY && ecdsa.private_key_set_bytes(key, .SECP256R1, secret)
}

// ── Certificates of others ──

// What a server showed, in words. nil when it can't be read. The caller owns it (`wire_free` and `free`).
certificate_info :: proc(der: []u8, now: Moment) -> ^Certificate_Info {
	c, err := x509.parse(der, context.temp_allocator)
	if err != .None do return nil
	info := new(Certificate_Info)
	subject, _ := x509.parse_dn(c.raw_subject, context.temp_allocator)
	issuer, _ := x509.parse_dn(c.raw_issuer, context.temp_allocator)
	get :: proc(names: []x509.DN_Attribute, type: x509.DN_Attribute_Type) -> string {
		value, _ := x509.dn_get(names, type)
		return visible(value, 200, context.allocator)
	}
	info.subject, info.issuer, info.organization = get(subject, .Common_Name), get(issuer, .Common_Name), get(subject, .Organization)
	sum: [32]u8
	hash.hash(.SHA256, der, sum[:])
	hex := "0123456789abcdef"
	text := make([]u8, 64)
	for v, i in sum do text[2 * i], text[2 * i + 1] = hex[v >> 4], hex[v & 15]
	info.sha256 = string(text)
	info.not_before, info.not_after = f64(time.to_unix_seconds(c.not_before)), f64(time.to_unix_seconds(c.not_after))
	info.is_self_signed = string(c.raw_subject) == string(c.raw_issuer)
	info.is_expired = now > info.not_after || now < info.not_before
	return info
}
