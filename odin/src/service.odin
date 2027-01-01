package ice

// What Ice's window and Ice's service say to each other.
//
// The service is the part with the system's permission: it sees every connection, holds back what a rule blocks, records
// packets, and reads along. It decides nothing about what is shown, and it goes on when no window is there. The window
// belongs to the reader and has the record. They talk over a socket that only this reader can open. Each message is its
// length (four bytes, the small end first) and one `Request` or `Reply` as `wire.odin` writes it.

SERVICE_VERSION :: 1
MESSAGE_MAX :: 32 * 1024 * 1024
ASK_SECONDS :: 8 // then a connection goes on without an answer

// ── From the window ──

Request :: union {
	Say_Hello,
	Set_Watched,
	Set_Firewall,
	Set_Reading,
	Set_Authority,
	Give_Answer,
	Start_Capture,
	Stop_Capture,
	Got_Batch,
	Got_Packets,
	Forget_Everything,
}

Say_Hello :: struct { version: int }
Set_Watched :: struct { is_watched: bool } // while nobody looks, events come less often
Set_Firewall :: struct { policy: Firewall_Policy }
Set_Reading :: struct { policy: Reading_Policy }
Set_Authority :: struct { certificate, key: []u8 } // DER. Empty: read nothing any more
Give_Answer :: struct { flow: u64, allows: bool, remembers: bool }
Start_Capture :: struct { config: Capture_Config }
Stop_Capture :: struct {}
Got_Batch :: struct { number: u64 } // until this comes, the service keeps the batch
Got_Packets :: struct { number: u64 }
Forget_Everything :: struct {} // Ice is about to be removed

// ── From the service ──

Reply :: union {
	Welcome,
	Batch,
	Service_Status,
	Ask,
	Ask_Is_Over,
	Packet_Batch,
	Capture_Status,
	Done_Forgetting,
}

Welcome :: struct {
	version: int,
	can:     Abilities, // sent again when that changes
	started: Moment, // the service. What was open before this and isn't among what it says now is over
}
Batch :: struct { number: u64, events: []Event }
Ask_Is_Over :: struct { flow: u64 }
Done_Forgetting :: struct {}

// What the service can do on this system. The window doesn't offer what isn't here.
Ability :: enum u8 { Block, Block_Sites, Ask_First, Capture, Read, Names, Amounts }
Abilities :: bit_set[Ability; u32]

Service_Status :: struct {
	is_filtering:  bool,
	is_reading:    bool,
	has_authority: bool,
	mode:          Firewall_Mode,
	open:          int,
	blocked:       int,
	read:          int,
	waiting:       int, // events in the journal
	memory:        u64,
	problem:       string, // in words for the reader, "" when there is none
}

// A connection that waits for an answer.
Ask :: struct {
	flow:       u64,
	program:    ^Program,
	host:       string,
	remote:     Address,
	port:       u16,
	at:         Moment,
	expires_at: Moment,
}

// ── Packets ──

Capture_Config :: struct {
	network:     string, // "" for the one the system prefers
	filter:      string, // as libpcap reads it
	is_monitor:  bool, // Wi-Fi without belonging to a network
	channel:     int, // 0: all of them in turn
	bytes_max:   int, // of each packet
	is_promiscuous: bool, // also what is meant for other computers
}

Captured :: struct {
	number:  u64,
	at:      Moment,
	size:    int, // as it was on the way
	link:    i32, // libpcap's number for what the bytes begin with
	pid:     i32, // 0 when nobody knows
	program: string,
	network: string,
	bytes:   []u8,
}

Packet_Batch :: struct { number: u64, packets: []Captured }

Capture_Status :: struct {
	is_running: bool,
	network:    string,
	link:       i32,
	seen, lost: u64,
	channel:    int,
	problem:    string,
}
