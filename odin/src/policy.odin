package ice

// What the reader decided: which connections may leave, and which are read. These go to the service as they are, and stay
// in the record.

// ── Rules ──

Firewall_Mode :: enum u8 { Watch, Ask, Rules, Lockdown }
Rule_Action :: enum u8 { Allow, Block, Tell }
Rule_Direction :: enum u8 { Any, Out, In }
Signer_Match_Kind :: enum u8 { None, System, Team }

// An Allow only counts for a program with this signature, because anybody can claim a name. A Block holds with or without it.
Signer_Match :: struct {
	kind: Signer_Match_Kind,
	team: string,
	id:   string, // "" for every program of that team
}

Rule :: struct {
	id:         u64,
	name:       string,
	is_on:      bool,
	action:     Rule_Action,
	direction:  Rule_Direction,
	bundle_id:  string,
	path:       string,
	signer:     Signer_Match,
	site:       string, // "example.com" or "*.example.com"
	address:    string, // "198.51.100.7" or "198.51.100.0/24"
	port:       u16, // 0: any
	created_at: Moment,
	expires_at: Moment, // 0: never
	notes:      string,
}

List_Kind :: enum u8 { Trackers, Telemetry, Ads, Harmful, Own }
List_Action :: enum u8 { Off, Tell, Block }

Firewall_Policy :: struct {
	mode:      Firewall_Mode,
	rules:     []Rule, // the first that fits decides
	lists:     [List_Kind]List_Action,
	own_sites: []string, // from the lists the reader brought in, sorted
}

FIREWALL_DEFAULT :: Firewall_Policy{lists = {.Trackers = .Tell, .Telemetry = .Tell, .Ads = .Off, .Harmful = .Tell, .Own = .Tell}}

Decision :: struct {
	action:   Rule_Action,
	is_drop:  bool,
	rule:     u64, // 0: none
	rule_name: string,
	list:     List_Kind,
	has_list: bool,
}

// ── Reading along ──

READ_PORTS := [?]u16{80, 443, 3000, 5000, 8000, 8080, 8443, 8888}
READ_PORTS_MAX :: 64

// Never read, whatever is asked: what a certificate of Ice's would break, and what is nobody's business.
READ_EXCEPT := [?]string{
	"apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "push.apple.com", "gsa.apple.com", "ocsp.apple.com",
	"digicert.com", "letsencrypt.org", "1password.com", "bankofamerica.com", "chase.com", "stripe.com",
}

Reading_Policy :: struct {
	is_on:           bool,
	bundle_ids:      []string,
	paths:           []string,
	sites:           []string,
	except:          []string,
	ports:           []u16,
	turns_http3:     bool, // turn HTTP/3 away so that it goes on where Ice can read it
	reads_plain:     bool,
	names_in_http3:  bool,
	tells_about_vpn: bool,
	bytes_max:       int, // kept of each connection
}

reading_default :: proc() -> Reading_Policy { return {except = READ_EXCEPT[:], ports = READ_PORTS[:], reads_plain = true, bytes_max = 1_048_576} }

reading_has_targets :: proc(p: Reading_Policy) -> bool { return p.is_on && len(p.bundle_ids) + len(p.paths) + len(p.sites) > 0 }

// "example.com" stands for itself and everything below it.
is_site_in :: proc(site: string, list: []string) -> bool {
	for entry in list do if is_site_like(site, entry) do return true
	return false
}

@(private = "file")
is_app_read :: proc(p: Reading_Policy, app: ^Program) -> bool {
	for id in p.bundle_ids do if id != "" && id == app.bundle_id do return true
	for path in p.paths do if path != "" && path == app.path do return true
	return false
}

reading_wants :: proc(p: Reading_Policy, app: ^Program, site: string, port: u16) -> bool {
	if !p.is_on || is_site_in(site, p.except) do return false
	if is_site_in(site, p.sites) do return true
	ports := len(p.ports) > 0 ? p.ports[:min(len(p.ports), READ_PORTS_MAX)] : READ_PORTS[:]
	for q in ports do if q == port && q > 0 do return is_app_read(p, app)
	return false
}

// Whether HTTP/3 to this site is turned away. Without a name yet, `may` says whether it is worth waiting for one.
reading_turns_away :: proc(p: Reading_Policy, app: ^Program, site: string) -> (yes, may: bool) {
	if !reading_has_targets(p) || !p.turns_http3 do return
	is_app := is_app_read(p, app)
	if site == "" do return false, is_app || len(p.sites) > 0
	if is_site_in(site, p.except) do return
	yes = is_app || is_site_in(site, p.sites)
	return yes, yes
}

// ── What else the reader said ──

// This very file is fine, until it changes.
Pin :: struct {
	path, name: string,
	sha256:     string,
	at:         Moment,
	notes:      string,
}

// Everything the reader can set. Kept as one, so that a new Ice reads an old one's.
Preferences :: struct {
	is_set_up:        bool, // setup was finished or put off
	opens_at_login:   bool,
	notifies:         bool,
	only_serious:     bool,
	shows_rate:       bool, // in the menu bar or the tray
	looks_for_updates: bool,
	serves_metrics:   bool,
	is_strict_away:   bool, // on a Wi-Fi that isn't trusted
	mode_away:        Firewall_Mode,
	trusted_networks: []Trusted_Network,
	firewall:         Firewall_Policy,
	reading:          Reading_Policy,
	pins:             []Pin,
	update_checked_at: Moment, // the last try, whatever came of it. The first one is put off for a day this way
	update_answered_at: Moment, // the last time there was an answer
	held:             Network_Held, // the stricter mode that is on because of the network
	told:             []Told,
}

// What the reader was notified about, so that they don't hear it again too soon.
Told :: struct { key: string, at: Moment }

// Known by its router. The name is only for showing.
Trusted_Network :: struct { signature, name: string }
