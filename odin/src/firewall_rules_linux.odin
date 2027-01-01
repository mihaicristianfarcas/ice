package ice

import "core:fmt"
import "core:os"
import "core:strings"
import "core:time"

// The part of the kernel's firewall that is Ice's: one table of its own, which nobody else's rules know about and which goes
// as a whole. It is written by `nft`, the program every distribution keeps in step with its kernel, in one step that either
// works or changes nothing. Talking to nf_tables directly would mean writing that program again, for a table that changes
// when Ice starts, when it stops, and when the reader switches the firewall or the reading on. And this way anybody can
// look at it with `nft list table inet ice_odin`, and take it away.
//
// Only the first packets of a connection come to Ice. A mark in the kernel's list of connections says how far it is, so the
// rest passes with one comparison, at full speed. Two bits of somebody else's use of these marks are never touched.
//
// - While Ice only watches, it gets copies (`log`), and no packet ever waits for it.
// - While a rule could stop something, the first packets wait in a queue. With `bypass` the kernel lets everything pass when
//   nobody reads the queue, so if Ice dies, traffic goes on.
//
// What a packet meets elsewhere stays as it is: Ice's chains only accept, which means "as far as Ice is concerned", and the
// rules of Docker, a VPN or another firewall still have their say.

MARK_STATE :: 0x07000000
MARK_LOOKS :: 0x01000000 // the first packets come to Ice
MARK_PASSED :: 0x02000000
MARK_BLOCKED :: 0x03000000
MARK_READ :: 0x04000000 // like LOOKS, and goes to whoever reads along
MARK_UDP :: 0x08000000 // so that the kernel can be asked for these alone
MARK_ALL :: 0x0f000000

OWN_MARK :: 0x1c000000 // on the packets of Ice's own connections to servers
OWN_MASK :: 0xff000000

FILTER_QUEUE :: 7483 // the queue, and the group of the copies
NAMES_GROUP :: 7484 // lookups and their answers
FIRST_PACKETS :: 8 // of each connection are enough for its name while Ice only watches
PACKET_COPY :: 4_096 // bytes of each

Firewall_Kind :: enum u8 { Nothing, Copies, Holds }
Firewall_Setup :: struct { kind: Firewall_Kind, reads: bool, port_v4, port_v6: u16 }

@(private = "file")
NFT_PLACES := [?]string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/usr/local/sbin/nft"}
NFT_MISSING :: "Ice needs the program “nft” to hold connections back. Install the package nftables, then restart the computer."

// False when `nft` didn't take them. It says why on the error output, which the system keeps with the service.
firewall_load :: proc(setup: Firewall_Setup) -> (problem: string) {
	nft := firewall_program()
	if nft == "" do return NFT_MISSING
	out, code := program_output({nft, firewall_rules(setup)}, 10 * time.Second, 64 * 1024)
	delete(out)
	return code == 0 ? "" : "This system’s firewall didn’t accept Ice’s rules, so nothing is held back."
}

firewall_program :: proc() -> string {
	for place in NFT_PLACES do if os.exists(place) do return place
	return ""
}

firewall_remove :: proc() {
	nft := firewall_program()
	if nft == "" do return
	// The first line makes it, so that taking it away works when there is none.
	out, _ := program_output({nft, "table inet ice_odin\ndelete table inet ice_odin"}, 10 * time.Second, 64 * 1024)
	delete(out)
}

firewall_rules :: proc(setup: Firewall_Setup) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintln(&b, "table inet ice_odin\ndelete table inet ice_odin")
	if setup.kind == .Nothing do return strings.to_string(b)
	state := fmt.tprintf("ct mark & 0x%08x", MARK_STATE)
	first := setup.kind == .Holds ? fmt.tprintf("queue flags bypass to %d", FILTER_QUEUE) : fmt.tprintf("ct original packets <= %d log group %d snaplen %d queue-threshold 1", FIRST_PACKETS, FILTER_QUEUE, PACKET_COPY)
	names := fmt.tprintf("log group %d snaplen %d queue-threshold 1", NAMES_GROUP, PACKET_COPY)
	keeps := fmt.tprintf("ct mark & 0x%08x |", ~u32(MARK_ALL))

	fmt.sbprintln(&b, "table inet ice_odin {")
	// Which connections are Ice's business at all, and that they are new. One that was open before Ice came has no mark.
	fmt.sbprintln(&b, "\tchain first {")
	fmt.sbprintln(&b, "\t\tmeta l4proto != { tcp, udp } accept")
	fmt.sbprintln(&b, "\t\tct direction reply accept")
	fmt.sbprintfln(&b, "\t\t%s {{ 0x%08x, 0x%08x }} accept", state, MARK_PASSED, MARK_BLOCKED)
	fmt.sbprintln(&b, "\t\tip daddr 224.0.0.0/3 accept") // to many at once, and 255.255.255.255
	fmt.sbprintln(&b, "\t\tip6 daddr ff00::/8 accept")
	fmt.sbprintln(&b, "\t\tct state untracked accept")
	fmt.sbprintfln(&b, "\t\t%s 0 ct state new tcp flags & (fin | syn | rst | ack) == syn ct mark set %s 0x%08x", state, keeps, MARK_LOOKS)
	fmt.sbprintfln(&b, "\t\t%s 0 ct state new meta l4proto udp ct mark set %s 0x%08x", state, keeps, MARK_LOOKS | MARK_UDP)
	fmt.sbprintfln(&b, "\t\t%s {{ 0x%08x, 0x%08x }} %s", state, MARK_LOOKS, MARK_READ, first)
	fmt.sbprintln(&b, "\t}")
	// A blocked connection ends at once instead of hanging. What ends it for the other side may still leave.
	// The kernel counts the message that says so (ICMP) as part of the connection it is about.
	fmt.sbprintln(&b, "\tchain refuse {")
	fmt.sbprintln(&b, "\t\tmeta l4proto != { tcp, udp } accept")
	fmt.sbprintln(&b, "\t\ttcp flags & rst == rst accept")
	fmt.sbprintln(&b, "\t\tmeta l4proto tcp reject with tcp reset")
	fmt.sbprintln(&b, "\t\treject with icmpx port-unreachable")
	fmt.sbprintln(&b, "\t}")

	// After the kernel has found out which connection a packet belongs to (-200), and before addresses are changed (-100), so
	// Ice sees where an app wanted to go.
	fmt.sbprintln(&b, "\tchain out {\n\t\ttype filter hook output priority -150; policy accept;")
	fmt.sbprintfln(&b, "\t\tmeta mark & 0x%08x == 0x%08x accept", u32(OWN_MASK), OWN_MARK)
	fmt.sbprintfln(&b, "\t\tudp dport 53 %s", names)
	fmt.sbprintln(&b, "\t\toifname \"lo\" accept\n\t\tjump first\n\t}")
	fmt.sbprintln(&b, "\tchain out_refuse {\n\t\ttype filter hook output priority -149; policy accept;")
	fmt.sbprintfln(&b, "\t\t%s 0x%08x jump refuse\n\t}}", state, MARK_BLOCKED)
	// After the usual firewalls (0): what they turn away never arrives, and isn't asked about.
	fmt.sbprintln(&b, "\tchain in {\n\t\ttype filter hook input priority 10; policy accept;")
	fmt.sbprintfln(&b, "\t\tudp sport 53 %s", names)
	fmt.sbprintln(&b, "\t\tiifname \"lo\" accept")
	fmt.sbprintfln(&b, "\t\ttcp sport 53 ct direction reply %s", names)
	fmt.sbprintln(&b, "\t\tjump first\n\t}")
	fmt.sbprintln(&b, "\tchain in_refuse {\n\t\ttype filter hook input priority 11; policy accept;")
	fmt.sbprintfln(&b, "\t\t%s 0x%08x jump refuse\n\t}}", state, MARK_BLOCKED)
	if setup.reads {
		fmt.sbprintln(&b, "\tchain read {\n\t\ttype nat hook output priority -101; policy accept;")
		if setup.port_v4 != 0 do fmt.sbprintfln(&b, "\t\tmeta nfproto ipv4 meta l4proto tcp %s 0x%08x redirect to :%d", state, MARK_READ, setup.port_v4)
		if setup.port_v6 != 0 do fmt.sbprintfln(&b, "\t\tmeta nfproto ipv6 meta l4proto tcp %s 0x%08x redirect to :%d", state, MARK_READ, setup.port_v6)
		fmt.sbprintln(&b, "\t}")
	}
	fmt.sbprintln(&b, "}")
	return strings.to_string(b)
}
