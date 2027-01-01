package ice

import "core:strings"
import CF "core:sys/darwin/CoreFoundation"
import Sec "core:sys/darwin/Security"

// Whether this Mac believes Ice's certificates, and whether a server is who it says. macOS itself answers both.

TLS_HOW :: "Install it with “brew install openssl@3”."

tls_files :: proc() -> [][2]string {
	@(static, rodata) files := [?][2]string{
		{"/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib"},
		{"/usr/local/opt/openssl@3/lib/libssl.3.dylib", "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib"},
		{"/opt/local/libexec/openssl3/lib/libssl.3.dylib", "/opt/local/libexec/openssl3/lib/libcrypto.3.dylib"},
	}
	return files[:]
}

// Homebrew's OpenSSL has a list of certificates of its own. It doesn't know what a company added to this Mac, or what
// somebody took away in Keychain Access. So macOS is asked about each server, as it would be by any other app.
TLS_ASKS_SYSTEM :: true
tls_trust_system :: proc(t: ^Tls, ctx: rawptr) -> bool { return true }

// Can take a while: macOS may fetch a certificate that the server forgot to send.
trust_judge :: proc(chain: [][]u8, name: string) -> (is_trusted: bool, why: string) {
	if len(chain) == 0 do return false, "it showed no certificate"
	host := cf_text(name)
	defer CF.Release(CF.TypeRef(host))
	policy := Sec.SecPolicyCreateSSL(true, host)
	defer CF.Release(CF.TypeRef(policy))
	return trust_ask(chain, policy)
}

@(private = "file")
trust_ask :: proc(chain: [][]u8, policy: Sec.SecPolicyRef) -> (is_trusted: bool, why: string) {
	certificates := make([]rawptr, len(chain), context.temp_allocator)
	defer for certificate in certificates do if certificate != nil do CF.Release(CF.TypeRef(certificate))
	for der, i in chain {
		certificates[i] = rawptr(cf_certificate(der))
		if certificates[i] == nil do return false, "its certificate can’t be read"
	}
	list := CF.ArrayCreate(nil, raw_data(certificates), CF.Index(len(certificates)), &CF.kTypeArrayCallBacks)
	defer CF.Release(CF.TypeRef(list))
	trust: Sec.SecTrustRef
	if Sec.SecTrustCreateWithCertificates(CF.TypeRef(list), CF.TypeRef(policy), &trust) != 0 do return false, "macOS can’t check its certificate"
	defer CF.Release(CF.TypeRef(trust))
	error: CF.ErrorRef
	if Sec.SecTrustEvaluateWithError(trust, &error) do return true, ""
	if error == nil do return false, "macOS doesn’t trust it"
	defer CF.Release(CF.TypeRef(error))
	words := CF.ErrorCopyDescription(error)
	defer CF.Release(CF.TypeRef(words))
	text, _ := CF.StringCopyToOdinString(words, context.temp_allocator)
	return false, text
}

@(private = "file")
cf_text :: proc(text: string) -> CF.StringRef {
	return CF.StringCreateWithBytes(nil, raw_data(text), CF.Index(len(text)), CF.StringEncoding(CF.StringBuiltInEncodings.UTF8), false)
}

@(private = "file")
cf_certificate :: proc(der: []u8) -> Sec.SecCertificateRef {
	data := CF.DataCreate(nil, raw_data(der), CF.Index(len(der)))
	defer CF.Release(CF.TypeRef(data))
	return Sec.SecCertificateCreateWithData(nil, data)
}

@(private = "file")
cf_table :: proc(keys, values: []rawptr) -> CF.DictionaryRef {
	return CF.DictionaryCreate(nil, raw_data(keys), raw_data(values), CF.Index(len(keys)), &CF.kTypeDictionaryKeyCallBacks, &CF.kTypeDictionaryValueCallBacks)
}

// macOS is shown a certificate for a name that doesn't exist, and asked whether it would believe a website with it.
authority_is_trusted :: proc(authority: Authority) -> bool {
	signer, ok := authority_signer(authority)
	if !ok do return false
	defer authority_signer_clear(&signer)
	probe := "ice-trust-probe.local"
	leaf := authority_leaf(&signer, probe, now_moment(), context.temp_allocator)
	if leaf == nil do return false
	is_trusted, _ := trust_judge({leaf, authority.certificate}, probe)
	return is_trusted
}

// macOS itself asks for the reader's password, and says what for. Only websites may be proven with it, no programs and no mail.
authority_trust :: proc(authority: Authority) -> (problem: string) {
	root := cf_certificate(authority.certificate)
	if root == nil do return "macOS can’t read Ice’s certificate."
	defer CF.Release(CF.TypeRef(root))
	// The reader finds it in Keychain Access then, and can remove it there.
	add := cf_table({rawptr(Sec.kSecClass), rawptr(Sec.kSecValueRef)}, {rawptr(Sec.kSecClassCertificate), rawptr(root)})
	defer CF.Release(CF.TypeRef(add))
	status := Sec.SecItemAdd(add, nil)
	if status == 0 || status == DUPLICATE_ITEM {
		policy := Sec.SecPolicyCreateSSL(true, nil)
		defer CF.Release(CF.TypeRef(policy))
		result := i32(Sec.SecTrustSettingsResult.TrustRoot)
		number := CF.NumberCreate(nil, .SInt32Type, &result)
		defer CF.Release(CF.TypeRef(number))
		for_websites := cf_table({rawptr(CF.STR("kSecTrustSettingsPolicy")), rawptr(CF.STR("kSecTrustSettingsResult"))}, {rawptr(policy), rawptr(number)})
		defer CF.Release(CF.TypeRef(for_websites))
		status = Sec.SecTrustSettingsSetTrustSettings(root, .User, CF.TypeRef(for_websites))
	}
	if status == 0 || is_cancelled(status) do return ""
	return trust_words("macOS didn’t take the certificate. ", status)
}

// Takes every certificate Ice ever made on this Mac out of the keychain, and macOS's trust in it.
authority_untrust :: proc(authority: Authority) -> (problem: string) {
	name := cf_text(AUTHORITY_NAME)
	defer CF.Release(CF.TypeRef(name))
	wanted := cf_table(
		{rawptr(Sec.kSecClass), rawptr(Sec.kSecAttrLabel), rawptr(Sec.kSecMatchLimit), rawptr(Sec.kSecReturnRef)},
		{rawptr(Sec.kSecClassCertificate), rawptr(name), rawptr(Sec.kSecMatchLimitAll), rawptr(CF.kBooleanTrue)},
	)
	defer CF.Release(CF.TypeRef(wanted))
	found: CF.TypeRef
	if Sec.SecItemCopyMatching(wanted, &found) != 0 || found == nil do return ""
	defer CF.Release(found)
	list := CF.ArrayRef(found)
	for i in 0 ..< CF.ArrayGetCount(list) {
		certificate := Sec.SecCertificateRef(CF.ArrayGetValueAtIndex(list, i))
		for domain in ([?]Sec.SecTrustSettingsDomain{.User, .Admin}) {
			settings: CF.ArrayRef
			if Sec.SecTrustSettingsCopyTrustSettings(certificate, domain, &settings) != 0 do continue
			if settings != nil do CF.Release(CF.TypeRef(settings))
			status := Sec.SecTrustSettingsRemoveTrustSettings(certificate, domain)
			if is_cancelled(status) do return "It needs your permission."
			if status != 0 do return trust_words("", status)
		}
		one := []rawptr{rawptr(certificate)}
		items := CF.ArrayCreate(nil, raw_data(one), 1, &CF.kTypeArrayCallBacks)
		defer CF.Release(CF.TypeRef(items))
		gone := cf_table({rawptr(Sec.kSecClass), rawptr(Sec.kSecMatchItemList)}, {rawptr(Sec.kSecClassCertificate), rawptr(items)})
		defer CF.Release(CF.TypeRef(gone))
		// One in the system's keychain stays. Without trust it is good for nothing.
		_ = Sec.SecItemDelete(gone)
	}
	return ""
}

@(private = "file")
DUPLICATE_ITEM :: -25299

@(private = "file")
is_cancelled :: proc(status: CF.OSStatus) -> bool { return status == -128 || status == -60006 }

@(private = "file")
trust_words :: proc(start: string, status: CF.OSStatus) -> string {
	words := Sec.SecCopyErrorMessageString(status, nil)
	if words == nil do return strings.concatenate({start, "macOS gave no reason."}, context.temp_allocator)
	defer CF.Release(CF.TypeRef(words))
	text, _ := CF.StringCopyToOdinString(words, context.temp_allocator)
	return strings.concatenate({start, text}, context.temp_allocator)
}
