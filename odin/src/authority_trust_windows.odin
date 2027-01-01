package ice

import win "core:sys/windows"

// Whether this computer believes Ice's certificates, and whether a server is who it says. Windows itself answers both.

TLS_HOW :: "Install “OpenSSL v3 Light” for Windows, or Git for Windows, which brings it."

// Only folders that an administrator alone can write to.
tls_files :: proc() -> [][2]string {
	@(static, rodata) files := [?][2]string{
		{"C:\\Program Files\\OpenSSL-Win64\\bin\\libssl-3-x64.dll", "C:\\Program Files\\OpenSSL-Win64\\bin\\libcrypto-3-x64.dll"},
		{"C:\\Program Files\\OpenSSL\\bin\\libssl-3-x64.dll", "C:\\Program Files\\OpenSSL\\bin\\libcrypto-3-x64.dll"},
		{"C:\\Program Files\\Git\\mingw64\\bin\\libssl-3-x64.dll", "C:\\Program Files\\Git\\mingw64\\bin\\libcrypto-3-x64.dll"},
	}
	return files[:]
}

// Windows doesn't have all of its roots in the store: it fetches one when it is first needed. A copy of the store would be
// missing those, and wouldn't know what a company or somebody in this house decided against. So Windows is asked about each
// server, as it would be by any other app.
TLS_ASKS_SYSTEM :: true
tls_trust_system :: proc(t: ^Tls, ctx: rawptr) -> bool { return true }

foreign import crypt32 "system:crypt32.lib"

@(private = "file")
Usage :: struct { count: win.DWORD, ids: [^]cstring }
@(private = "file")
Usage_Match :: struct { kind: win.DWORD, usage: Usage }
@(private = "file")
Chain_Wish :: struct { size: win.DWORD, usage: Usage_Match }
@(private = "file")
Server_Wish :: struct { size, side, leaves_out: win.DWORD, name: cstring16 }
@(private = "file")
Policy_Wish :: struct { size, flags: win.DWORD, more: rawptr }
@(private = "file")
Policy_Answer :: struct { size, error: win.DWORD, chain, element: win.LONG, more: rawptr }
@(private = "file")
Blob :: struct { size: win.DWORD, data: [^]u8 }

@(default_calling_convention = "system", private = "file")
foreign crypt32 {
	CertOpenStore :: proc(provider: uintptr, encoding: win.DWORD, crypto: rawptr, flags: win.DWORD, data: rawptr) -> win.HCERTSTORE ---
	CertAddEncodedCertificateToStore :: proc(store: win.HCERTSTORE, encoding: win.DWORD, der: [^]u8, size, what: win.DWORD, added: ^^win.CERT_CONTEXT) -> win.BOOL ---
	CertCreateCertificateContext :: proc(encoding: win.DWORD, der: [^]u8, size: win.DWORD) -> ^win.CERT_CONTEXT ---
	CertAddCertificateContextToStore :: proc(store: win.HCERTSTORE, certificate: ^win.CERT_CONTEXT, what: win.DWORD, added: ^^win.CERT_CONTEXT) -> win.BOOL ---
	CertSetCertificateContextProperty :: proc(certificate: ^win.CERT_CONTEXT, property, flags: win.DWORD, data: rawptr) -> win.BOOL ---
	CertFindCertificateInStore :: proc(store: win.HCERTSTORE, encoding, flags, kind: win.DWORD, what: rawptr, before: ^win.CERT_CONTEXT) -> ^win.CERT_CONTEXT ---
	CertDeleteCertificateFromStore :: proc(certificate: ^win.CERT_CONTEXT) -> win.BOOL ---
	CertGetCertificateChain :: proc(engine: rawptr, certificate: ^win.CERT_CONTEXT, at: ^win.FILETIME, more: win.HCERTSTORE, wish: ^Chain_Wish, flags: win.DWORD, reserved: rawptr, chain: ^rawptr) -> win.BOOL ---
	CertFreeCertificateChain :: proc(chain: rawptr) ---
	CertVerifyCertificateChainPolicy :: proc(policy: uintptr, chain: rawptr, wish: ^Policy_Wish, answer: ^Policy_Answer) -> win.BOOL ---
}

@(private = "file")
X509_ASN :: 1 | 0x10000
@(private = "file")
STORE_MEMORY :: 2
@(private = "file")
STORE_SYSTEM :: 10 // CERT_STORE_PROV_SYSTEM_W
@(private = "file")
STORE_CURRENT_USER :: 1 << 16
@(private = "file")
STORE_READONLY :: 0x8000
@(private = "file")
STORE_ADD_ALWAYS :: 4
@(private = "file")
STORE_ADD_REPLACE :: 3
@(private = "file")
FIND_EXISTING :: 13 << 16
@(private = "file")
FIND_SUBJECT :: 8 << 16 | 7
@(private = "file")
PROPERTY_USAGE :: 9 // CERT_ENHKEY_USAGE_PROP_ID
@(private = "file")
POLICY_SSL :: 4

// Can take a while: Windows may fetch a root that it hasn't needed before.
trust_judge :: proc(chain: [][]u8, name: string) -> (is_trusted: bool, why: string) {
	if len(chain) == 0 do return false, "it showed no certificate"
	more := CertOpenStore(STORE_MEMORY, 0, nil, 0, nil)
	if more == nil do return false, "Windows can’t check its certificate"
	defer win.CertCloseStore(more, 0)
	leaf: ^win.CERT_CONTEXT
	defer if leaf != nil do win.CertFreeCertificateContext(leaf)
	for der, i in chain do CertAddEncodedCertificateToStore(more, X509_ASN, raw_data(der), win.DWORD(len(der)), STORE_ADD_ALWAYS, i == 0 ? &leaf : nil)
	if leaf == nil do return false, "its certificate can’t be read"

	for_servers := [1]cstring{"1.3.6.1.5.5.7.3.1"}
	wish := Chain_Wish{size_of(Chain_Wish), {0, {1, raw_data(for_servers[:])}}}
	built: rawptr
	if !CertGetCertificateChain(nil, leaf, nil, more, &wish, 0, nil, &built) do return false, "Windows can’t check its certificate"
	defer CertFreeCertificateChain(built)
	server := Server_Wish{size_of(Server_Wish), 2, 0, win.utf8_to_wstring(name, context.temp_allocator)}
	policy := Policy_Wish{size_of(Policy_Wish), 0, &server}
	answer := Policy_Answer{size = size_of(Policy_Answer)}
	if !CertVerifyCertificateChainPolicy(POLICY_SSL, built, &policy, &answer) do return false, "Windows can’t check its certificate"
	switch answer.error {
	case 0: return true, ""
	case 0x800b0101: return false, "its certificate has expired"
	case 0x800b0109, 0x800b010a: return false, "nobody this computer trusts vouches for it"
	case 0x800b010f: return false, "its certificate is for another name"
	case 0x800b010c: return false, "its certificate was revoked"
	}
	return false, "Windows doesn’t trust it"
}

// ── The list of this user ──

@(private = "file")
roots_open :: proc(flags: win.DWORD = 0) -> win.HCERTSTORE { return CertOpenStore(STORE_SYSTEM, 0, nil, STORE_CURRENT_USER | flags, rawptr(win.L("Root"))) }

authority_is_trusted :: proc(authority: Authority) -> bool {
	if len(authority.certificate) == 0 do return false
	own := CertCreateCertificateContext(X509_ASN, raw_data(authority.certificate), win.DWORD(len(authority.certificate)))
	if own == nil do return false
	defer win.CertFreeCertificateContext(own)
	store := roots_open(STORE_READONLY)
	if store == nil do return false
	defer win.CertCloseStore(store, 0)
	found := CertFindCertificateInStore(store, X509_ASN, 0, FIND_EXISTING, own, nil)
	if found == nil do return false
	win.CertFreeCertificateContext(found)
	return true
}

// Windows shows the certificate and asks the reader itself. Only websites may be proven with it, no programs and no mail.
authority_trust :: proc(authority: Authority) -> (problem: string) {
	own := CertCreateCertificateContext(X509_ASN, raw_data(authority.certificate), win.DWORD(len(authority.certificate)))
	if own == nil do return "Windows can’t read Ice’s certificate."
	defer win.CertFreeCertificateContext(own)
	// A list of one purpose: 1.3.6.1.5.5.7.3.1, servers. Without it the certificate would be good for everything.
	purposes := [?]u8{0x30, 10, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1}
	blob := Blob{len(purposes), raw_data(purposes[:])}
	if !CertSetCertificateContextProperty(own, PROPERTY_USAGE, 0, &blob) do return "Windows can’t limit Ice’s certificate to websites, so Ice didn’t add it."
	store := roots_open()
	if store == nil do return "Windows doesn’t open this user’s list of certificates."
	defer win.CertCloseStore(store, 0)
	if CertAddCertificateContextToStore(store, own, STORE_ADD_REPLACE, nil) do return ""
	return win.GetLastError() == 1223 ? "" : "Windows didn’t take the certificate." // 1223: the reader said no
}

// Every certificate Ice ever made for this user.
authority_untrust :: proc(authority: Authority) -> (problem: string) {
	store := roots_open()
	if store == nil do return "Windows doesn’t open this user’s list of certificates."
	defer win.CertCloseStore(store, 0)
	for _ in 0 ..< 32 {
		found := CertFindCertificateInStore(store, X509_ASN, 0, FIND_SUBJECT, rawptr(win.L(AUTHORITY_NAME)), nil)
		if found == nil do return ""
		// This lets go of it as well, whatever comes of it.
		if !CertDeleteCertificateFromStore(found) do return "Windows still trusts Ice’s certificate. It asks before it lets go of one."
	}
	return ""
}
