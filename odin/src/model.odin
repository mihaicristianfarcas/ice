package ice

import "core:math"
import "core:sync"
import "core:time"

// Seconds since 1970.
Moment :: f64

Transport :: enum u8 { TCP, UDP }
Flow_State :: enum u8 { Active, Closed, Blocked }

// A program, for as long as one of its connections is kept.
Program :: struct {
	path:       string, // "" when the system didn't say
	name:       string, // what a person would call it
	command:    string, // how it was started, with secrets taken out
	parents:    string, // "zsh, started by Terminal"
	parent:     string, // the one that started it, "" for the system
	file_name:  string,
	pid:        i32,
	changed_at: Moment, // when its file last changed, 0 when unknown
	is_system:  bool,
	icon:       ^Icon `wire:"-"`,
	uses:       int `wire:"-"`,

	// What only the system's own tools or the file itself can say. Empty or Unknown when nobody did.
	bundle_id:  string, // macOS: "com.apple.Safari". Elsewhere "", and the path is what tells programs apart
	user:       u32,
	signer:     Signer,
	sha256:     string, // of the file, in hex
	starts_by:  string, // what starts it by itself: a login item, a service, a scheduled task
	origin:     string, // where it was downloaded from, as the system noted it
	injected:   []string, // libraries that somebody had it load
	is_changed: Certainty, // the running code is no longer what was signed
	is_debugged: Certainty,
	ancestry:   []Ancestor, // the one that started it first
	acting:     Ancestor, // the helper that opened the connection for it, pid 0: it did so itself
	started_at: Moment, // with the number and the path, this names one run of it. 0 when unknown
}

Certainty :: enum u8 { Unknown, No, Yes }

Ancestor :: struct { pid: i32, name, path: string }

Signer_Kind :: enum u8 { Unknown, System, Developer, Ad_Hoc, Nobody }

// Who vouches for a program. Only what was checked against the system's own certificates counts as Developer.
Signer :: struct {
	kind: Signer_Kind,
	team: string, // macOS: the team ID. Windows: who the certificate was made out to
	id:   string, // the signing identifier
	hash: string,
}

Sample :: struct {
	offset:   f32, // seconds after the connection began
	out, inn: u64,
}

// When bytes moved, not just how many. At most this many samples, merged into wider steps as a connection ages.
SAMPLES_MAX :: 64

Activity :: struct {
	samples: [dynamic]Sample,
	step:    f32,
}

activity_add :: proc(a: ^Activity, offset: f64, out, inn: u64) {
	if out == 0 && inn == 0 do return
	if a.step == 0 do a.step = 0.25
	at := f32(max(0, offset))
	last := len(a.samples) - 1
	if last >= 0 && math.floor(a.samples[last].offset / a.step) >= math.floor(at / a.step) {
		a.samples[last].out += out
		a.samples[last].inn += inn
	} else {
		append(&a.samples, Sample{at, out, inn})
	}
	for len(a.samples) > SAMPLES_MAX {
		a.step *= 2
		n := 0
		for s, i in a.samples {
			if i > 0 && math.floor(a.samples[n - 1].offset / a.step) == math.floor(s.offset / a.step) {
				a.samples[n - 1].out += s.out
				a.samples[n - 1].inn += s.inn
			} else {
				a.samples[n] = s
				n += 1
			}
		}
		resize(&a.samples, n)
	}
}

// New ones go at the end: the record keeps their numbers.
Flag :: enum u8 {
	Odd_Place, On_Schedule, Sent_More, Not_Encrypted, Bare_Address, Unusual_Port,
	Unsigned, Ad_Hoc, First_Time, Tracker, Harmful, Rule_Matched, Secret_Sent, Private_Lookups, Lookup_Tunnel, Odd_Name,
	File_Changed, Odd_Greeting, Odd_Certificate, Downloaded, Just_Made, Hidden_Name, Around_VPN, Injected,
}
Flags :: bit_set[Flag; u32]

Severity :: enum u8 { Note, Warning, Serious }

// `flags` of a flow says which there are, this says what was seen.
Finding :: struct {
	flag:     Flag,
	severity: Severity,
	title:    string,
	detail:   string,
}

// ── What was said on a connection ──

Header :: struct { name, value: string }

Web_Frame :: struct {
	at:          Moment,
	is_outbound: bool,
	kind:        string, // "text", "binary", "close" and so on
	preview:     string,
	size:        int,
}

// One request and its answer.
Exchange :: struct {
	id:              u64,
	at:              Moment,
	method, path:    string,
	host:            string,
	version:         string,
	request_headers: []Header,
	request_body:    []u8, // at most as much as Ice keeps
	request_size:    int, // all of it
	status:          int, // 0 until it was answered
	reason:          string,
	answer_headers:  []Header,
	answer_body:     []u8,
	answer_size:     int,
	is_decrypted:    bool,
	took:            f64, // seconds, 0 until it was answered
	frames:          []Web_Frame,
	is_unsaved:      bool `wire:"-"`, // the record doesn't have it yet
}

Chunk :: struct {
	at:           Moment,
	is_outbound:  bool,
	is_decrypted: bool,
	bytes:        []u8,
	is_unsaved:   bool `wire:"-"`,
}

Certificate_Info :: struct {
	subject, issuer, organization: string,
	sha256:                        string,
	not_before, not_after:         Moment,
	is_self_signed, is_expired:    bool,
}

// What the first packet of an encrypted connection says in the open.
Hello :: struct {
	name:        string,
	protocols:   []string, // ALPN
	version:     string,
	ciphers:     int,
	ja4:         string,
	certificate: ^Certificate_Info, // only when Ice read along
}

Name_Answer :: struct { name, kind, value: string, ttl: u32 }

Name_Question :: struct {
	id:          u16,
	is_response: bool,
	name, kind:  string,
	answers:     []Name_Answer,
}

// One lookup that led here.
Lookup :: struct {
	asked_at, answered_at: Moment,
	server:                Address,
	addresses:             int, // how many came back
}

Flow :: struct {
	id:                  u64,
	program:             ^Program,
	host:                string, // the name it was reached by, "" when only the address is known
	started, last_moved: Moment,
	ended:               Moment, // 0 while it is open
	secured_at:          Moment, // when its greeting was seen, 0 otherwise
	out, inn:            u64,
	activity:            Activity,
	lookup:              Lookup, // asked_at 0: none was seen
	local, remote:       Address,
	local_port:          u16,
	remote_port:         u16,
	transport:           Transport,
	state:               Flow_State,
	is_inbound:          bool,
	is_uncounted:        bool, // the system didn't say how much moved
	was_open:            bool, // it was there before Ice began to look
	flags:               Flags,
	owner:               Owner `wire:"-"`,
	greeting:            bool, // Ice saw it say hello over TLS

	hello:               ^Hello,
	question:            ^Name_Question, // for a connection to a name server
	exchanges:           [dynamic]Exchange,
	chunks:              [dynamic]Chunk,
	findings:            [dynamic]Finding,
	cnames:              []string, // the names between the one that was asked for and the address
	network:             string, // the interface it went through, "" until the system says
	is_vpn:              bool,
	is_read:             bool, // Ice read along
	blocked_by:          string, // the rule or the list
	is_switched:         bool, // HTTP/3 that Ice turned away so that the app goes on over HTTP/2. Nobody's rule
	is_served:           bool, // the service sees it, also while there is no window
	is_abridged:         bool, // what was said is in the record, not here
	unsaved:             Unsaved `wire:"-"`, // what the record doesn't know of it yet
	unread:              string, // why Ice didn't read along though it was asked to, "" otherwise
	is_carried:          bool `wire:"-"`, // it goes through this very window, so only that knows when it ends
}

Unsaved :: bit_set[enum u8 { Row, Words }; u8] // `Words`: also something that a search looks at

// Only this counts as blocked. The state alone also stands for what was switched to HTTP/2.
flow_is_blocked :: proc(f: ^Flow) -> bool { return f.state == .Blocked && !f.is_switched }

@(private = "file")
last_id: u64

// Unlike any other on this computer, also after a restart: the time in microseconds, or one more than the last.
flow_id_new :: proc() -> u64 {
	now := u64(time.to_unix_nanoseconds(time.now()) / 1_000)
	for {
		last := sync.atomic_load(&last_id)
		id := max(now, last + 1)
		if _, is_mine := sync.atomic_compare_exchange_strong(&last_id, last, id); is_mine do return id
	}
}

flow_bytes :: proc(f: ^Flow) -> u64 { return f.out + f.inn }
flow_end :: proc(f: ^Flow) -> Moment { return f.ended > 0 ? f.ended : f.last_moved }

flow_destination :: proc(f: ^Flow) -> string { return f.host != "" ? f.host : address_text(f.remote) }
