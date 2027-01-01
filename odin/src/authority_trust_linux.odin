package ice

import "core:c"
import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:time"

// Whether this computer believes Ice's certificates. On Linux there is one list for most programs, which only an administrator
// changes, and Firefox and Chromium each have one of their own, which belongs to the reader.

TLS_HOW :: "Install the package libssl3 or openssl from your distribution."

tls_files :: proc() -> [][2]string {
	@(static, rodata) files := [?][2]string{{"libssl.so.3", "libcrypto.so.3"}}
	return files[:]
}

// OpenSSL itself checks who a server is, with the list that every other program here uses. A certificate that a company put
// there counts, also when it isn't a root (`X509_V_FLAG_PARTIAL_CHAIN`), because that is what they meant.
TLS_ASKS_SYSTEM :: false
trust_judge :: proc(chain: [][]u8, name: string) -> (is_trusted: bool, why: string) { return false, "" }
tls_trust_system :: proc(t: ^Tls, ctx: rawptr) -> bool { return t.SSL_CTX_set_default_verify_paths(ctx) == c.int(1) }

// ── The list of the system ──

@(private = "file")
Trust_Folder :: struct { folder, command: string, can_limit: bool }

// Debian and Ubuntu, Fedora and its family, Arch, openSUSE. Two of them can say what a certificate is good for.
@(private = "file", rodata)
TRUST_FOLDERS := [?]Trust_Folder{
	{"/usr/local/share/ca-certificates", "update-ca-certificates", false},
	{"/etc/pki/ca-trust/source/anchors", "update-ca-trust", true},
	{"/etc/ca-certificates/trust-source/anchors", "update-ca-trust", true},
	{"/etc/pki/trust/anchors", "update-ca-certificates", false},
}

@(private = "file")
TRUST_FILE :: "ice-local-inspection.crt"

// What the system made of it, for programs that ask who a website is.
@(private = "file", rodata)
TRUST_BUNDLES := [?]string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem"}

@(private = "file")
TRUST_PATIENCE :: 5 * time.Minute // for somebody to find their password

authority_is_trusted :: proc(authority: Authority) -> bool {
	if len(authority.certificate) == 0 do return false
	text := authority_pem(authority.certificate, context.temp_allocator)
	for bundle in TRUST_BUNDLES {
		info, err := os.stat(bundle, context.temp_allocator)
		if err != nil || info.size > 16 * 1024 * 1024 do continue
		all, err2 := os.read_entire_file(bundle, context.temp_allocator)
		if err2 == nil && strings.contains(string(all), text) do return true
	}
	return false
}

authority_trust :: proc(authority: Authority) -> (problem: string) {
	if len(authority.certificate) == 0 do return "Ice has no certificate yet."
	place, is_known := trust_folder()
	if !is_known do return "Ice doesn’t know how this Linux keeps its certificates, so it can’t add its own."
	text := authority_pem(authority.certificate, context.temp_allocator)
	if place.can_limit do text = authority_pem_for_websites(authority.certificate, context.temp_allocator)
	// The certificate is part of the command. No file waits somewhere to be exchanged for another one.
	problem = trust_as_root(fmt.tprintf("umask 022; printf %%s '%s' > '%s/%s' && %s", text, place.folder, TRUST_FILE, place.command))
	if problem != "" do return
	browsers_trust(authority)
	if !authority_is_trusted(authority) do return "The system took the certificate, but doesn’t use it."
	return
}

authority_untrust :: proc(authority: Authority) -> (problem: string) {
	browsers_forget()
	is_there := false
	script := strings.builder_make(context.temp_allocator)
	for place in TRUST_FOLDERS {
		path := fmt.tprintf("%s/%s", place.folder, TRUST_FILE)
		if !os.exists(path) do continue
		is_there = true
		fmt.sbprintf(&script, "rm -f '%s' && %s%s; ", path, place.command, place.command == "update-ca-certificates" ? " --fresh" : "")
	}
	return is_there ? trust_as_root(strings.to_string(script)) : ""
}

@(private = "file")
trust_folder :: proc() -> (place: Trust_Folder, ok: bool) {
	for p in TRUST_FOLDERS do if os.is_directory(p.folder) && tool_find(p.command) != "" do return p, true
	return
}

@(private = "file")
trust_as_root :: proc(script: string) -> (problem: string) {
	command := make([dynamic]string, context.temp_allocator)
	if !is_root() {
		pkexec := tool_find("pkexec")
		if pkexec == "" do return "It needs an administrator’s permission, and pkexec, which asks for it, isn’t on this computer."
		append(&command, pkexec)
	}
	append(&command, "/bin/sh", "-c", script)
	out, code := program_output(command[:], TRUST_PATIENCE, 1024 * 1024)
	delete(out)
	switch code {
	case 0: return ""
	case 126, 127: return "It needs an administrator’s permission."
	}
	return "The system didn’t take the change to its certificates."
}

// "" when it isn't here. Only where the system itself keeps its programs.
@(private = "file")
tool_find :: proc(name: string) -> string {
	for folder in ([?]string{"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"}) {
		path := strings.concatenate({folder, name}, context.temp_allocator)
		if os.is_file(path) do return path
	}
	return ""
}

// ── Firefox and Chromium ──

// Each profile has a list of its own. `certutil` comes with NSS and is the only thing that may write to it. "C,," is for
// websites alone, no programs and no mail.
@(private = "file")
browser_lists :: proc() -> [dynamic]string {
	lists := make([dynamic]string, context.temp_allocator)
	home := os.get_env("HOME", context.temp_allocator)
	if home == "" do return lists
	for folder in ([?]string{"/.pki/nssdb", "/snap/chromium/current/.pki/nssdb"}) {
		path := strings.concatenate({home, folder}, context.temp_allocator)
		if os.exists(strings.concatenate({path, "/cert9.db"}, context.temp_allocator)) do append(&lists, path)
	}
	for folder in ([?]string{"/.mozilla/firefox", "/snap/firefox/common/.mozilla/firefox", "/.var/app/org.mozilla.firefox/.mozilla/firefox", "/.config/mozilla/firefox"}) {
		found, _ := filepath.glob(strings.concatenate({home, folder, "/*/cert9.db"}, context.temp_allocator), context.temp_allocator)
		for path in found do if len(lists) < 32 do append(&lists, os.dir(path))
	}
	return lists
}

// They show their own warning when this didn't work, so it isn't worth a sentence here.
@(private = "file")
browsers_trust :: proc(authority: Authority) {
	certutil := tool_find("certutil")
	if certutil == "" do return
	browsers_forget()
	// It only takes a certificate from a file or a pipe.
	script := `printf %s "$0" | "$1" -A -d "sql:$2" -n "$3" -t C,,`
	text := authority_pem(authority.certificate, context.temp_allocator)
	for list in browser_lists() {
		out, _ := program_output({"/bin/sh", "-c", script, text, certutil, list, AUTHORITY_NAME}, 10 * time.Second, 64 * 1024)
		delete(out)
	}
}

@(private = "file")
browsers_forget :: proc() {
	certutil := tool_find("certutil")
	if certutil == "" do return
	for list in browser_lists() {
		// One at a time, until there is none: an earlier Ice may have left its own under the same name.
		for _ in 0 ..< 8 {
			out, code := program_output({certutil, "-D", "-d", strings.concatenate({"sql:", list}, context.temp_allocator), "-n", AUTHORITY_NAME}, 10 * time.Second, 64 * 1024)
			delete(out)
			if code != 0 do break
		}
	}
}
