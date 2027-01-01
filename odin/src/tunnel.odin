package ice

import "core:fmt"
import "core:hash"
import "core:math"
import "core:strings"

// Names that carry data out, and names that a program made up. A lookup reaches the internet from nearly everywhere, also
// from where nothing else may, so what is put into a name gets out.

// Texts live until the end of the call from outside.
Name_Finding :: struct {
	flag:     Flag, // Lookup_Tunnel or Odd_Name
	severity: Severity,
	detail:   string,
}

// `kind` is what was asked for ("A", "TXT"), "" when it isn't known.
name_examine :: proc(host: string, kind := "") -> (found: Name_Finding, ok: bool) {
	name := name_cleaned(host)
	if name == "" || strings.index_byte(name, '.') < 0 || is_long_name_normal(name) do return
	if _, is_address := address_parse(name); is_address do return
	labels := name_labels(name)
	if len(labels) < 2 do return
	// Services announce themselves with a line in front, and other alphabets are written with xn--.
	for l in labels do if l[0] == '_' || strings.has_prefix(l, "xn--") do return
	second := labels[len(labels) - 2]
	base := strings.concatenate({second, ".", labels[len(labels) - 1]}, context.temp_allocator)

	if len(labels) >= 3 {
		below := labels[:len(labels) - 2]
		longest := below[0]
		for l in below do if len(l) > len(longest) do longest = l
		together := strings.concatenate(below, context.temp_allocator)
		h_all, h := entropy_of(together), entropy_of(longest)
		is_carrier := kind == "TXT" || kind == "NULL" || kind == "CNAME" || kind == "MX"
		switch {
		case len(name) >= 80 && len(together) >= 52 && h_all >= 3.6:
			return {.Lookup_Tunnel, .Serious, fmt.tprintf("Oversized high-entropy DNS query (%d chars, H=%.2f bits/char) under %s, characteristic of DNS tunneling or data exfiltration.", len(name), h_all, base)}, true
		case len(longest) >= 32 && (h >= 3.85 || is_encoded(longest)):
			return {.Lookup_Tunnel, .Warning, fmt.tprintf("Encoded %d-char subdomain label (H=%.2f bits/char) under %s.", len(longest), h, base)}, true
		case is_carrier && len(longest) >= 24 && (h >= 3.65 || is_encoded(longest)):
			return {.Lookup_Tunnel, .Warning, fmt.tprintf("High-entropy %s query (%d-char label, H=%.2f) under %s, a common DNS C2/tunneling channel.", kind, len(longest), h, base)}, true
		}
	}

	// A name that nobody would choose: no vowels, or digits all over.
	if len(second) < 14 || strings.index_byte(second, '-') >= 0 do return
	h, letters := entropy_of(second), letters_of(second)
	vowels := f64(letters.vowels) / f64(max(1, letters.letters))
	digits := f64(letters.digits) / f64(len(second))
	if h >= 3.7 && (vowels < 0.14 || letters.longest_run >= 6) || h >= 3.8 && digits >= 0.28 && letters.letters >= 6 {
		return {.Odd_Name, .Warning, fmt.tprintf("Algorithmic-looking domain '%s' (len=%d, H=%.2f, vowels=%.0f%%, max consonants=%d).", base, len(second), h, vowels * 100, letters.longest_run)}, true
	}
	return
}

// In small letters, without the dot at the end. "" for what is too long to be a name.
@(private = "file")
name_cleaned :: proc(host: string) -> string {
	if len(host) > 255 do return ""
	return strings.to_lower(strings.trim_right(strings.trim_space(host), "."), context.temp_allocator)
}

@(private = "file")
name_labels :: proc(name: string) -> []string {
	labels := make([dynamic]string, context.temp_allocator)
	rest := name
	for l in strings.split_iterator(&rest, ".") do if l != "" do append(&labels, l)
	return labels[:]
}

// How many bits each letter carries. Words have about three, what a machine wrote has more.
entropy_of :: proc(text: string) -> (h: f64) {
	if len(text) < 2 do return 0
	counts: [129]int // the last is for everything beyond ASCII
	for i in 0 ..< len(text) do counts[min(text[i], 128)] += 1
	for n in counts do if n > 0 {
		p := f64(n) / f64(len(text))
		h -= p * math.log2(p)
	}
	return
}

// Hex or base32.
@(private = "file")
is_encoded :: proc(label: string) -> bool {
	if len(label) < 24 do return false
	is_hex, is_base32 := true, true
	digits, letters := 0, 0
	for i in 0 ..< len(label) do switch label[i] {
	case '0', '1', '8', '9': digits += 1; is_base32 = false
	case '2' ..= '7': digits += 1
	case 'a' ..= 'f': letters += 1
	case 'g' ..= 'z': letters += 1; is_hex = false
	case: return false
	}
	if digits < 4 do return false
	return is_hex && letters >= 4 || is_base32 && letters >= 12 && len(label) >= 32
}

@(private = "file")
letters_of :: proc(label: string) -> (n: struct { letters, vowels, digits, longest_run: int }) {
	run := 0
	for i in 0 ..< len(label) do switch label[i] {
	case '0' ..= '9': n.digits += 1; run = 0
	case 'a', 'e', 'i', 'o', 'u', 'y': n.letters += 1; n.vowels += 1; run = 0
	case 'b' ..= 'd', 'f' ..= 'h', 'j' ..= 'n', 'p' ..= 't', 'v' ..= 'x', 'z':
		n.letters += 1
		run += 1
		n.longest_run = max(n.longest_run, run)
	case: run = 0
	}
	return
}

// Whose names are long and look random every day.
is_long_name_normal :: proc(name: string) -> bool {
	for rest := name; rest != ""; {
		for site in LONG_NAMES do if rest == site do return true
		dot := strings.index_byte(rest, '.')
		if dot < 0 do break
		rest = rest[dot + 1:]
	}
	return false
}

@(private = "file", rodata)
LONG_NAMES := [?]string{
	"in-addr.arpa", "ip6.arpa", "local", "lan", "home.arpa",
	"apple.com", "icloud.com", "aaplimg.com", "apple-dns.net", "mzstatic.com", "cdn-apple.com", "icloud-content.com",
	"googleapis.com", "googleusercontent.com", "googlevideo.com", "1e100.net", "gstatic.com", "google.com", "gvt1.com", "gvt2.com",
	"amazonaws.com", "cloudfront.net", "awsstatic.com", "aws.dev",
	"akadns.net", "akamaiedge.net", "akamaitechnologies.com", "akamai.net", "edgesuite.net", "edgekey.net", "akamaized.net",
	"cloudflare.net", "cloudflare.com", "cloudflare-dns.com", "workers.dev", "pages.dev", "fastly.net", "fastlylb.net",
	"azureedge.net", "trafficmanager.net", "windows.net", "microsoft.com", "office.com", "office365.com", "msedge.net", "live.com",
	"github.com", "githubusercontent.com", "githubassets.com", "tailscale.com", "tailscale.io", "ts.net",
	"whatsapp.net", "fbcdn.net", "facebook.com", "cdninstagram.com", "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co",
	"sentry.io", "datadoghq.com", "stripe.com", "slack.com", "discord.gg", "discordapp.com",
	"digicert.com", "letsencrypt.org", "verisign.com", "sectigo.com",
}

// ── Many different names under one ──

BURST_NAMES :: 25 // different ones …
BURST_SECONDS :: 600 // … in this time
BURST_NAMES_MAX :: 500
BURSTS_MAX :: 1_024

// One short name says nothing. Dozens of different ones under the same site, minutes apart, are data in pieces.
Bursts :: map[string]Burst

Burst :: struct {
	since, last: Moment,
	names:       [dynamic]u64, // only what is left of each after hashing: enough to tell them apart
}

bursts_free :: proc(b: ^Bursts) {
	for key, burst in b { delete(key); delete(burst.names) }
	delete(b^)
	b^ = nil
}

bursts_note :: proc(b: ^Bursts, app, host: string, now: Moment) -> (found: Name_Finding, ok: bool) {
	name := name_cleaned(host)
	if name == "" || is_long_name_normal(name) do return
	labels := name_labels(name)
	if len(labels) < 3 do return
	for l in labels do if l[0] == '_' do return
	base := strings.join(labels[len(labels) - 2:], ".", context.temp_allocator)
	below := strings.join(labels[:len(labels) - 2], ".", context.temp_allocator)
	// "api-7" and its brothers are ordinary.
	if len(below) < 12 || entropy_of(below) < 3.3 do return

	key := strings.concatenate({app, "|", base}, context.temp_allocator)
	if key not_in b {
		if len(b) >= BURSTS_MAX {
			stalest, at := "", math.INF_F64
			for k, burst in b do if burst.last < at do stalest, at = k, burst.last
			old_key, old := delete_key(b, stalest)
			delete(old_key)
			delete(old.names)
		}
		b[strings.clone(key)] = {since = now}
	}
	burst := &b[key]
	if abs(now - burst.since) > BURST_SECONDS {
		clear(&burst.names)
		burst.since = now
	}
	burst.last = now
	mark, is_new := hash.fnv64a(transmute([]u8)below), true
	for n in burst.names do if n == mark { is_new = false; break }
	if is_new && len(burst.names) < BURST_NAMES_MAX do append(&burst.names, mark)
	if len(burst.names) < BURST_NAMES do return
	return {.Lookup_Tunnel, .Serious, fmt.tprintf("Observed %d distinct high-entropy subdomains queried under %s within %dm, a strong DNS tunneling/exfiltration signature.", len(burst.names), base, BURST_SECONDS / 60)}, true
}
