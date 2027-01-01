package ice

import "core:fmt"
import "core:strings"

// A packet in words: one line for the list, every field of every layer for whoever wants to know, and its bytes. What these
// return lives until the end of the frame.

// The `from` and `to` of a line in the list, and what it says.
Packet_Summary :: struct {
	from, to, kind, info, program: string, // `program` is "curl (1337)", or ""
	is_damaged, is_encrypted:      bool,
}

Packet_Badge :: enum u8 { None, Valid, Invalid, Warning, Accent }
Packet_Field :: struct { name, value: string, badge: Packet_Badge }

// One layer. `at` is where it is in the packet, when it is anywhere.
Packet_Section :: struct {
	id, title: string,
	at:        Packet_Part,
	has_bytes: bool,
	fields:    []Packet_Field,
}

@(private = "file")
Flag_Name :: struct { bit: u16, name: string }
@(private = "file", rodata)
RADIO_FLAGS := []Flag_Name{{0x01, "CFP"}, {0x02, "short preamble"}, {0x04, "WEP"}, {0x08, "fragmented"}, {0x10, "FCS at end"}, {0x20, "data pad"}, {0x40, "bad FCS"}, {0x80, "short GI"}}
@(private = "file", rodata)
CHANNEL_FLAGS := []Flag_Name{{0x10, "turbo"}, {0x20, "CCK"}, {0x40, "OFDM"}, {0x80, "2 GHz"}, {0x100, "5 GHz"}, {0x200, "passive"}, {0x400, "dynamic CCK-OFDM"}, {0x800, "GFSK"}}
@(private = "file", rodata)
FRAME_FLAGS := []Flag_Name{{0x01, "ToDS"}, {0x02, "FromDS"}, {0x04, "more fragments"}, {0x08, "retry"}, {0x10, "power management"}, {0x20, "more data"}, {0x40, "protected"}, {0x80, "+HTC/order"}}
@(private = "file", rodata)
ABILITY_FLAGS := []Flag_Name{{0x01, "ESS"}, {0x02, "IBSS"}, {0x10, "privacy"}, {0x20, "short preamble"}, {0x100, "spectrum management"}, {0x200, "QoS"}, {0x400, "short slot time"}, {0x1000, "radio measurement"}}
@(private = "file", rodata)
TCP_FLAGS := []Flag_Name{{0x100, "NS"}, {0x80, "CWR"}, {0x40, "ECE"}, {0x20, "URG"}, {TCP_ACK, "ACK"}, {TCP_PSH, "PSH"}, {TCP_RST, "RST"}, {TCP_SYN, "SYN"}, {TCP_FIN, "FIN"}}

@(private = "file")
flag_names :: proc(value: u16, table: []Flag_Name) -> string {
	names := make([dynamic]string, context.temp_allocator)
	for f in table do if value & f.bit != 0 do append(&names, f.name)
	return strings.join(names[:], ", ", context.temp_allocator)
}

@(private = "file")
with_flags :: proc(value: u16, digits: int, table: []Flag_Name) -> string {
	names := flag_names(value, table)
	return names == "" ? fmt.tprintf("0x%0*x", digits, value) : fmt.tprintf("0x%0*x [%s]", digits, value, names)
}

// ── Names ──

link_words :: proc(link: i32) -> string {
	switch link {
	case LINK_NULL: return "BSD Loopback (DLT_NULL)"
	case LINK_LOOP: return "OpenBSD Loopback (DLT_LOOP)"
	case LINK_ETHERNET: return "Ethernet II (DLT_EN10MB)"
	case LINK_RAW, LINK_RAW_BSD, LINK_RAW_OPENBSD: return "Raw IP (DLT_RAW)"
	case LINK_RADIOTAP: return "Radiotap 802.11 (DLT_IEEE802_11_RADIO)"
	case LINK_PKTAP, LINK_PKTAP_FILE: return "Apple PKTAP (DLT_PKTAP)"
	case LINK_COOKED: return "Linux cooked (DLT_LINUX_SLL)"
	case LINK_COOKED2: return "Linux cooked (DLT_LINUX_SLL2)"
	}
	return fmt.tprintf("DLT %d", link)
}

protocol_name :: proc(p: u8) -> string {
	switch p {
	case 0: return "Hop-by-Hop options"
	case 1: return "ICMP"
	case 2: return "IGMP"
	case 6: return "TCP"
	case 17: return "UDP"
	case 41: return "IPv6 encapsulation"
	case 43: return "Routing header"
	case 44: return "Fragment header"
	case 47: return "GRE"
	case 50: return "ESP"
	case 51: return "AH"
	case 58: return "ICMPv6"
	case 59: return "No next header"
	case 60: return "Destination options"
	}
	return "unknown"
}

ether_type_name :: proc(t: u16) -> string {
	switch t {
	case 0x0800: return "IPv4"
	case 0x0806: return "ARP"
	case 0x86dd: return "IPv6"
	case 0x8100: return "802.1Q VLAN"
	case 0x888e: return "EAPOL (802.1X)"
	case 0x88cc: return "LLDP"
	}
	return "unknown"
}

// The service a port is known for, "" when it isn't known for any. `words_port` says it in plainer words, for fewer of them.
port_service :: proc(port: u16, t: Transport) -> string {
	switch port {
	case 20: return "FTP data"
	case 21: return "FTP"
	case 22: return "SSH"
	case 23: return "Telnet"
	case 25: return "SMTP"
	case 53: return "DNS"
	case 67, 68: return "DHCP"
	case 80: return "HTTP"
	case 110: return "POP3"
	case 123: return "NTP"
	case 137 ..= 139: return "NetBIOS"
	case 143: return "IMAP"
	case 161, 162: return "SNMP"
	case 389: return "LDAP"
	case 443: return t == .UDP ? "QUIC (HTTP/3)" : "HTTPS"
	case 445: return "SMB"
	case 465: return "SMTPS"
	case 500, 4500: return "IPsec IKE"
	case 587: return "SMTP submission"
	case 636: return "LDAPS"
	case 853: return "DNS over TLS"
	case 993: return "IMAPS"
	case 995: return "POP3S"
	case 1194: return "OpenVPN"
	case 1883: return "MQTT"
	case 1900: return "SSDP"
	case 3306: return "MySQL"
	case 3389: return "RDP"
	case 3478 ..= 3481: return "STUN/TURN"
	case 5060, 5061: return "SIP"
	case 5222: return "XMPP"
	case 5223: return "Apple Push"
	case 5228: return "Google FCM"
	case 5351: return "NAT-PMP"
	case 5353: return "mDNS"
	case 5432: return "PostgreSQL"
	case 5900: return "VNC"
	case 6379: return "Redis"
	case 8080: return "HTTP alt"
	case 8443: return "HTTPS alt"
	case 27017: return "MongoDB"
	case 41641: return t == .UDP ? "Tailscale" : ""
	case 51820: return "WireGuard"
	}
	return ""
}

@(private = "file")
port_words :: proc(port: u16, t: Transport) -> string {
	name := port_service(port, t)
	return name == "" ? fmt.tprintf("%d", port) : fmt.tprintf("%d (%s)", port, name)
}

// "93.184.216.34:443", "[2001:db8::1]:443"
packet_end_text :: proc(a: Address, port: u16) -> string {
	return fmt.tprintf(a.is_v6 ? "[%s]:%d" : "%s:%d", address_text(a), port)
}

@(private = "file")
icmp_words :: proc(i: Icmp_Layer) -> string {
	name := "other"
	if i.is_v6 do switch i.kind {
	case 1: name = "Destination unreachable"
	case 2: name = "Packet too big"
	case 3: name = "Time exceeded"
	case 128: name = "Echo request"
	case 129: name = "Echo reply"
	case 133: name = "Router solicitation"
	case 134: name = "Router advertisement"
	case 135: name = "Neighbor solicitation"
	case 136: name = "Neighbor advertisement"
	}
	else do switch i.kind {
	case 0: name = "Echo reply"
	case 3: name = "Destination unreachable"
	case 5: name = "Redirect"
	case 8: name = "Echo request"
	case 11: name = "Time exceeded"
	}
	return fmt.tprintf("%s (type %d, code %d)", name, i.kind, i.code)
}

packet_note_words :: proc(l: ^Packet_Layers) -> string {
	switch l.note {
	case .None: return ""
	case .Unknown_Link: return fmt.tprintf("Unsupported link type %d", l.note_number)
	case .Cut_Pktap: return "Truncated PKTAP header"
	case .Bad_Pktap: return fmt.tprintf("Malformed PKTAP header length %d", l.note_number)
	case .Cut_Loopback: return "Truncated loopback header"
	case .Unknown_Family: return fmt.tprintf("Loopback address family %d", l.note_number)
	case .Unknown_Ip: return fmt.tprintf("Unknown raw IP version %d", l.note_number)
	case .Bad_Radio: return "Malformed Radiotap header"
	case .Damaged: return "Bad FCS: the frame was corrupted over the air"
	case .Cut_Wifi: return "Truncated 802.11 header"
	case .Encrypted: return "Encrypted payload: IP/TCP are not visible without the network key"
	case .Cut_Ethernet: return "Truncated Ethernet header"
	case .Cut_Vlan: return "Truncated 802.1Q VLAN tag"
	case .Cut_Cooked: return "Truncated Linux cooked header"
	}
	return ""
}

@(private = "file")
quic_kind_words :: proc(k: Quic_Kind) -> string {
	switch k {
	case .Initial: return "Initial"
	case .Early: return "0-RTT"
	case .Handshake: return "Handshake"
	case .Retry: return "Retry"
	case .Versions: return "Version negotiation"
	case .Protected: return "1-RTT"
	}
	return ""
}

@(private = "file")
hex_text :: proc(b: []u8) -> string { return fmt.tprintf("%x", string(b)) }

@(private = "file")
network_name :: proc(l: ^Packet_Layers, bytes: []u8) -> string {
	m, ok := l.management.?
	if !ok do return ""
	e := wifi_elements(part_bytes(bytes, m.elements))
	return wifi_name(&e)
}

// Which program macOS says it is. What it did for another one belongs to that one.
packet_pktap_program :: proc(p: Pktap_Layer, bytes: []u8) -> (pid: i32, name: string) {
	if helper := visible(string(part_bytes(bytes, p.helper)), 20); helper != "" && p.helper_pid > 0 do return p.helper_pid, helper
	if program := visible(string(part_bytes(bytes, p.program)), 20); program != "" && p.pid > 0 do return p.pid, program
	return
}

// ── One line ──

packet_summary :: proc(l: ^Packet_Layers, c: ^Captured) -> (s: Packet_Summary) {
	name, pid := c.program, c.pid
	if name == "" do if p, ok := l.pktap.?; ok do pid, name = packet_pktap_program(p, c.bytes)
	if name != "" do s.program = fmt.tprintf("%s (%d)", visible(name, NAME_MAX), pid)

	if w, ok := l.wifi.?; ok {
		if m, has := wifi_source(w); has do s.from = mac_text(m)
		if m, has := wifi_destination(w); has do s.to = mac_text(m)
		s.kind, s.info = "802.11", wifi_kind_words(w)
		if m, has := l.management.?; has {
			e := wifi_elements(part_bytes(c.bytes, m.elements))
			network := wifi_name(&e)
			s.info = fmt.tprintf("%s SSID=%s", s.info, network != "" ? network : "Hidden")
			if e.channel >= 0 do s.info = fmt.tprintf("%s ch=%d", s.info, e.channel)
		}
		if w.flags & WIFI_PROTECTED != 0 {
			s.is_encrypted = true
			s.info = fmt.tprintf("%s [encrypted]", s.info)
		}
	}
	if e, ok := l.ethernet.?; ok {
		s.from, s.to = mac_text(e.from), mac_text(e.to)
		s.kind, s.info = "Ethernet", fmt.tprintf("EtherType 0x%04x", e.type)
	}
	if k, ok := l.cooked.?; ok {
		if k.address_size == 6 do s.from = mac_text(k.address)
		s.kind, s.info = "Linux", fmt.tprintf("EtherType 0x%04x", k.type)
	}

	switch n in l.network {
	case Ipv4_Layer:
		s.from, s.to, s.kind = address_text(n.from), address_text(n.to), "IPv4"
		s.info = fmt.tprintf("protocol %d (%s)", n.protocol, protocol_name(n.protocol))
	case Ipv6_Layer:
		s.from, s.to, s.kind = address_text(n.from), address_text(n.to), "IPv6"
		s.info = fmt.tprintf("next header %d (%s)", n.protocol, protocol_name(n.protocol))
	case Arp_Layer:
		s.kind = "ARP"
		if n.operation == 1 do s.info = fmt.tprintf("Who has %s? Tell %s", address_text(n.target_ip), address_text(n.sender_ip))
		else do s.info = fmt.tprintf("%s is at %s", address_text(n.sender_ip), mac_text(n.sender))
	case Other_Network: s.kind = ether_type_name(n.type)
	}

	if e, ok := packet_ends(l); ok do s.from, s.to = packet_end_text(e.from, e.from_port), packet_end_text(e.to, e.to_port)
	said := part_size(l.payload)
	switch t in l.transport {
	case Tcp_Layer:
		s.kind = "TCP"
		switch {
		case l.hello != nil: s.kind, s.info = "TLS", hello_words(l.hello)
		case l.is_web: s.kind, s.info = "HTTP", l.web_line
		case l.lookup != nil: s.kind, s.info = "DNS", lookup_words(l.lookup)
		case: s.info = fmt.tprintf("%d to %d [%s] Seq=%d Ack=%d Win=%d Len=%d", t.from_port, t.to_port, flag_names(t.flags, TCP_FLAGS), t.sequence, t.acknowledged, t.window, said)
		}
	case Udp_Layer:
		s.kind, s.info = "UDP", ""
		q, is_quic := l.quic.?
		id := is_quic && q.to_id != {} && part_size(q.to_id) > 0 ? hex_text(part_bytes(c.bytes, q.to_id)) : "-"
		switch {
		case l.lookup != nil: s.kind, s.info = t.from_port == 5353 || t.to_port == 5353 ? "mDNS" : "DNS", lookup_words(l.lookup)
		case is_quic && q.kind == .Protected: s.kind, s.info = "QUIC", fmt.tprintf("%s DCID=%s Len=%d", quic_kind_words(q.kind), id, said)
		case is_quic: s.kind, s.info = "QUIC", fmt.tprintf("%s v0x%08x DCID=%s", quic_kind_words(q.kind), q.version, id)
		case: s.info = fmt.tprintf("%d to %d Len=%d", t.from_port, t.to_port, t.size)
		}
	case Icmp_Layer: s.kind, s.info = t.is_v6 ? "ICMPv6" : "ICMP", icmp_words(t)
	case Fragment: s.info = "IP fragment (no transport header)"
	case Other_Transport:
	}

	if s.kind == "" do s.kind = "Raw"
	if s.info == "" do s.info = packet_note_words(l)
	if packet_is_damaged(l) {
		s.is_damaged = true
		s.info = fmt.tprintf("[bad FCS] %s", s.info)
	}
	return
}

@(private = "file")
hello_words :: proc(h: ^Hello) -> string {
	name := visible(h.name, NAME_MAX)
	// Without a version only its beginning is here, and nothing is known about the rest.
	if h.version == "" do return name != "" ? fmt.tprintf("TLS ClientHello SNI=%s", name) : "TLS ClientHello, goes on in the next packet"
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, "%s ClientHello ", h.version)
	if name != "" do fmt.sbprintf(&b, "SNI=%s", name)
	else do strings.write_string(&b, "no SNI")
	if len(h.protocols) > 0 do fmt.sbprintf(&b, " ALPN=%s", visible(strings.join(h.protocols, ",", context.temp_allocator), NAME_MAX))
	return strings.to_string(b)
}

@(private = "file")
lookup_words :: proc(q: ^Name_Question) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, "%s %s %s", q.is_response ? "Response" : "Query", q.kind, visible(q.name, 253))
	if q.is_response do for a in q.answers {
		fmt.sbprintf(&b, ", %s", visible(a.value, 253))
		if strings.builder_len(b) > 1_000 do break // it is one line
	}
	return strings.to_string(b)
}

// ── Every layer ──

@(private = "file")
Fields :: [dynamic]Packet_Field

@(private = "file")
fields_make :: proc() -> Fields { return make(Fields, 0, 12, context.temp_allocator) }

@(private = "file")
put :: proc(f: ^Fields, name, value: string, badge := Packet_Badge.None) { append(f, Packet_Field{name, value, badge}) }

@(private = "file")
putf :: proc(f: ^Fields, name, format: string, arguments: ..any) { append(f, Packet_Field{name, fmt.tprintf(format, ..arguments), .None}) }

packet_sections :: proc(l: ^Packet_Layers, c: ^Captured) -> []Packet_Section {
	sections := make([dynamic]Packet_Section, 0, 10, context.temp_allocator)
	add :: proc(to: ^[dynamic]Packet_Section, id, title: string, at: Packet_Part, fields: Fields) {
		fields := fields
		append(to, Packet_Section{id, title, at, true, fields[:]})
	}
	b := c.bytes

	f := fields_make()
	putf(&f, "Captured length", "%d bytes", len(b))
	putf(&f, "Wire length", "%d bytes", c.size)
	put(&f, "Link layer", link_words(c.link))
	if n := part_size(l.payload); n > 0 do putf(&f, "Payload range", "%d..<%d (%d bytes)", l.payload.from, l.payload.to, n)
	add(&sections, "frame", "Frame", {0, i32(len(b))}, f)

	if p, ok := l.pktap.?; ok do add(&sections, "pktap", "Process (PKTAP)", p.at, pktap_fields(p, b))
	else if c.program != "" {
		f = fields_make()
		append(&f, Packet_Field{"Process", fmt.tprintf("%s (pid %d)", visible(c.program, NAME_MAX), c.pid), .Accent})
		append(&sections, Packet_Section{id = "program", title = "Process", fields = f[:]})
	}
	if o, ok := l.loopback.?; ok {
		f = fields_make()
		switch o.family {
		case 2: put(&f, "Address family", "IPv4 (AF_INET)")
		case 10, 23, 24, 28, 30: put(&f, "Address family", "IPv6 (AF_INET6)")
		case: putf(&f, "Address family", "AF %d", o.family)
		}
		add(&sections, "loopback", "Loopback header", o.at, f)
	}
	if k, ok := l.cooked.?; ok do add(&sections, "cooked", "Linux cooked header", k.at, cooked_fields(k))
	if r, ok := l.radio.?; ok do add(&sections, "radiotap", "Radiotap header", r.at, radio_fields(r, b))
	if w, ok := l.wifi.?; ok do add(&sections, "wifi", "802.11 header", w.at, wifi_fields(w))
	if m, ok := l.management.?; ok do add(&sections, "mgmt", "802.11 management frame", m.at, management_fields(m, b))
	if e, ok := l.ethernet.?; ok {
		f = fields_make()
		put(&f, "Destination", mac_words(e.to))
		put(&f, "Source", mac_words(e.from))
		if e.has_vlan do putf(&f, "VLAN ID", "%d", e.vlan)
		putf(&f, "EtherType", "0x%04x (%s)", e.type, ether_type_name(e.type))
		add(&sections, "ethernet", "Ethernet header", e.at, f)
	}
	if o, ok := l.llc.?; ok {
		f = fields_make()
		h := part_bytes(b, o.at)
		if len(h) == 8 {
			putf(&f, "DSAP", "0x%02x", h[0])
			putf(&f, "SSAP", "0x%02x", h[1])
			putf(&f, "Control", "0x%02x", h[2])
			putf(&f, "OUI", "%02x:%02x:%02x", h[3], h[4], h[5])
		}
		putf(&f, "EtherType", "0x%04x (%s)", o.type, ether_type_name(o.type))
		add(&sections, "llc", "LLC and SNAP header", o.at, f)
	}

	switch n in l.network {
	case Ipv4_Layer: add(&sections, "ipv4", "IPv4 header", n.at, ipv4_fields(n))
	case Ipv6_Layer: add(&sections, "ipv6", "IPv6 header", n.at, ipv6_fields(n))
	case Arp_Layer:
		f = fields_make()
		putf(&f, "Operation", "%d (%s)", n.operation, n.operation == 1 ? "request" : "reply")
		put(&f, "Sender MAC", mac_words(n.sender))
		put(&f, "Sender IP", address_text(n.sender_ip))
		put(&f, "Target MAC", mac_words(n.target))
		put(&f, "Target IP", address_text(n.target_ip))
		add(&sections, "arp", "ARP", n.at, f)
	case Other_Network:
		f = fields_make()
		putf(&f, "EtherType", "0x%04x (%s)", n.type, ether_type_name(n.type))
		add(&sections, "net-other", "Network layer", n.at, f)
	}

	switch t in l.transport {
	case Tcp_Layer: add(&sections, "tcp", "TCP header", t.at, tcp_fields(t, b, part_size(l.payload)))
	case Udp_Layer:
		f = fields_make()
		put(&f, "Source port", port_words(t.from_port, .UDP))
		put(&f, "Destination port", port_words(t.to_port, .UDP))
		putf(&f, "Length", "%d bytes", t.size)
		putf(&f, "Checksum", "0x%04x", t.checksum)
		add(&sections, "udp", "UDP header", t.at, f)
	case Icmp_Layer:
		f = fields_make()
		put(&f, "Type", icmp_words(t))
		putf(&f, "Checksum", "0x%04x", t.checksum)
		add(&sections, "icmp", t.is_v6 ? "ICMPv6 header" : "ICMP header", t.at, f)
	case Fragment:
		f = fields_make()
		putf(&f, "Payload", "%d bytes (subsequent fragment, no transport header)", part_size(t.at))
		add(&sections, "fragment", "IP fragment", t.at, f)
	case Other_Transport:
		f = fields_make()
		putf(&f, "Protocol", "%d (%s)", t.protocol, protocol_name(t.protocol))
		add(&sections, "trans-other", "Upper protocol", t.at, f)
	}

	if q := l.lookup; q != nil {
		f = fields_make()
		putf(&f, "Transaction ID", "0x%04x", q.id)
		put(&f, "Type", q.is_response ? "Response" : "Query")
		put(&f, "Question", fmt.tprintf("%s (%s)", visible(q.name, 253), q.kind), .Accent)
		for a in q.answers do putf(&f, "Answer", "%s, %s %s (TTL %d s)", visible(a.name, 253), a.kind, visible(a.value, 1_000), a.ttl)
		add(&sections, "dns", "DNS message", l.payload, f)
	}
	if h := l.hello; h != nil {
		f = fields_make()
		name := visible(h.name, NAME_MAX)
		if h.version == "" {
			if name != "" do put(&f, "Server name (SNI)", name, .Accent)
			put(&f, "The rest", "In the next packet")
		} else {
			put(&f, "Version", h.version)
			put(&f, "Server name (SNI)", name != "" ? name : "None", name != "" ? .Accent : .None)
			putf(&f, "Cipher suites", "%d (GREASE filtered)", h.ciphers)
			if len(h.protocols) > 0 do put(&f, "ALPN", visible(strings.join(h.protocols, ", ", context.temp_allocator), NAME_MAX))
			if h.ja4 != "" do put(&f, "JA4 fingerprint", h.ja4)
		}
		add(&sections, "tls", "TLS ClientHello", l.payload, f)
	}
	if q, ok := l.quic.?; ok {
		f = fields_make()
		put(&f, "Header form", q.kind == .Protected ? "Short" : "Long")
		put(&f, "Packet type", quic_kind_words(q.kind), .Accent)
		if q.kind != .Protected do putf(&f, "Version", "0x%08x", q.version)
		if part_size(q.to_id) > 0 do put(&f, "Destination CID", hex_text(part_bytes(b, q.to_id)))
		if part_size(q.from_id) > 0 do put(&f, "Source CID", hex_text(part_bytes(b, q.from_id)))
		add(&sections, "quic", "QUIC header", l.payload, f)
	}
	if l.note != .None {
		f = fields_make()
		put(&f, "Status", packet_note_words(l), packet_is_damaged(l) ? .Invalid : .Warning)
		append(&sections, Packet_Section{id = "note", title = "Note", fields = f[:]})
	}
	return sections[:]
}

@(private = "file")
pktap_fields :: proc(p: Pktap_Layer, b: []u8) -> Fields {
	f := fields_make()
	network, program := visible(string(part_bytes(b, p.network)), 24), visible(string(part_bytes(b, p.program)), 20)
	put(&f, "Interface", network != "" ? network : "-")
	put(&f, "Inner link type", link_words(p.inner))
	put(&f, "Direction", p.direction == .In ? "Coming in" : p.direction == .Out ? "Going out" : "Unknown")
	if p.pid > 0 || program != "" do put(&f, "Process", fmt.tprintf("%s (pid %d)", program, p.pid), .Accent)
	if p.helper_pid > 0 && p.helper_pid != p.pid do put(&f, "Effective process", fmt.tprintf("%s (pid %d)", visible(string(part_bytes(b, p.helper)), 20), p.helper_pid), .Accent)
	return f
}

@(private = "file")
cooked_fields :: proc(k: Cooked_Layer) -> Fields {
	f := fields_make()
	KINDS := [?]string{"To this computer", "To everyone", "To a group", "To another computer", "From this computer"}
	put(&f, "Packet type", int(k.kind) < len(KINDS) ? KINDS[k.kind] : fmt.tprintf("%d", k.kind))
	putf(&f, "Hardware type", "%d", k.hardware)
	if k.address_size == 6 do put(&f, "Source", mac_words(k.address))
	putf(&f, "EtherType", "0x%04x (%s)", k.type, ether_type_name(k.type))
	return f
}

@(private = "file")
radio_fields :: proc(r: Radio_Layer, b: []u8) -> Fields {
	f := fields_make()
	h := part_bytes(b, r.at)
	put(&f, "Version", "0")
	putf(&f, "Header length", "%d bytes", len(h))
	masks := strings.builder_make(context.temp_allocator)
	for at := 4; at + 4 <= len(h) && strings.builder_len(masks) < 200; at += 4 {
		if at > 4 do strings.write_byte(&masks, ' ')
		fmt.sbprintf(&masks, "0x%02x%02x%02x%02x", h[at + 3], h[at + 2], h[at + 1], h[at])
		if h[at + 3] & 0x80 == 0 do break
	}
	put(&f, "Present bitmasks", strings.to_string(masks))
	if .Clock in r.has do putf(&f, "TSFT (MAC timestamp)", "%d µs", r.clock)
	if .Flags in r.has do put(&f, "Flags", with_flags(u16(r.flags), 2, RADIO_FLAGS), r.flags & RADIO_DAMAGED != 0 ? .Invalid : .None)
	if .Rate in r.has do putf(&f, "Data rate", "%.1f Mb/s", f64(r.rate) / 2)
	if .Channel in r.has {
		channel := wifi_channel(int(r.frequency))
		putf(&f, "Channel frequency", "%d MHz (channel %s)", r.frequency, channel > 0 ? fmt.tprintf("%d", channel) : "?")
		put(&f, "Channel flags", with_flags(r.channel_flags, 4, CHANNEL_FLAGS))
	}
	if .Signal in r.has do putf(&f, "Antenna signal", "%d dBm", r.signal)
	if .Noise in r.has do putf(&f, "Antenna noise", "%d dBm", r.noise)
	if .Antenna in r.has do putf(&f, "Antenna index", "%d", r.antenna)
	return f
}

@(private = "file")
wifi_fields :: proc(w: Wifi_Layer) -> Fields {
	f := fields_make()
	putf(&f, "Protocol version", "%d", w.version)
	putf(&f, "Type / subtype", "%d / %d = %s", int(w.type), w.subtype, wifi_kind_words(w))
	put(&f, "Flags", with_flags(u16(w.flags), 2, FRAME_FLAGS), w.flags & WIFI_PROTECTED != 0 ? .Warning : .None)
	putf(&f, "Duration / ID", "%d", w.duration)
	NUMBERS := [4]string{"Address 1", "Address 2", "Address 3", "Address 4"}
	for n in 0 ..< int(w.address_count) do put(&f, NUMBERS[n], mac_words(w.addresses[n]))
	if w.type == .Control {
		put(&f, "Receiver (RA)", mac_words(w.addresses[0]))
		if w.address_count > 1 do put(&f, "Transmitter (TA)", mac_words(w.addresses[1]))
	} else {
		if m, ok := wifi_destination(w); ok do put(&f, "Destination (DA)", mac_words(m))
		if m, ok := wifi_source(w); ok do put(&f, "Source (SA)", mac_words(m))
		if m, ok := wifi_station(w); ok do put(&f, "BSSID", mac_words(m))
	}
	if w.has_sequence {
		putf(&f, "Sequence number", "%d", w.sequence >> 4)
		putf(&f, "Fragment number", "%d", w.sequence & 15)
	}
	if w.has_service do putf(&f, "QoS control", "0x%04x (TID %d)", w.service, w.service & 15)
	putf(&f, "Header length", "%d bytes", part_size(w.at))
	return f
}

@(private = "file")
management_fields :: proc(m: Wifi_Management, b: []u8) -> Fields {
	f := fields_make()
	e := wifi_elements(part_bytes(b, m.elements))
	if m.is_from_network {
		putf(&f, "Timestamp", "%d µs", m.clock)
		putf(&f, "Beacon interval", "%d TU (%.1f ms)", m.interval, f64(m.interval) * 1.024)
		put(&f, "Capability info", with_flags(m.abilities, 4, ABILITY_FLAGS))
	}
	name := wifi_name(&e)
	put(&f, "SSID", name != "" ? name : "Hidden", .Accent)
	if len(e.rates) > 0 {
		rates := strings.builder_make(context.temp_allocator)
		for rate, i in e.rates do fmt.sbprintf(&rates, rate % 2 == 0 ? "%s%d" : "%s%d.5", i > 0 ? " " : "", rate / 2)
		putf(&f, "Supported rates", "%s Mb/s", strings.to_string(rates))
	}
	if e.channel >= 0 do putf(&f, "DS parameter set", "channel %d", e.channel)
	if e.primary >= 0 do putf(&f, "HT operation", "primary channel %d", e.primary)
	if e.country != "" do put(&f, "Country", e.country)
	if e.rsn.is_there do put(&f, "RSN element (48)", wifi_suites_words(&e.rsn))
	if e.wpa.is_there do put(&f, "WPA vendor (221)", wifi_suites_words(&e.wpa))
	if m.is_from_network {
		put(&f, "Security", wifi_security(&e, m.abilities & 0x10 != 0))
		put(&f, "Wi-Fi standard", wifi_standard(&e))
		putf(&f, "Channel width", "%d MHz", wifi_width(&e))
	}
	if len(e.list) > 0 {
		list := strings.builder_make(context.temp_allocator)
		for tag, i in e.list do fmt.sbprintf(&list, "%s%d(%d)", i > 0 ? " " : "", tag[0], tag[1])
		put(&f, "Information elements", strings.to_string(list))
	}
	return f
}

@(private = "file")
ipv4_fields :: proc(h: Ipv4_Layer) -> Fields {
	f := fields_make()
	size := part_size(h.at)
	put(&f, "Version", "4")
	putf(&f, "Header length", "%d bytes (IHL %d)", size, size / 4)
	putf(&f, "DSCP / ECN", "DSCP %d, ECN %d", h.service >> 2, h.service & 3)
	putf(&f, "Total length", "%d bytes", h.total)
	putf(&f, "Identification", "0x%04x (%d)", h.id, h.id)
	SET := [4]string{"", "MF", "DF", "DF, MF"}
	putf(&f, "Flags", "0b%03b [%s]", h.flags, SET[h.flags & 3])
	putf(&f, "Fragment offset", "%d (%d bytes)", h.fragment, int(h.fragment) * 8)
	putf(&f, "Time to live", "%d", h.ttl)
	putf(&f, "Protocol", "%d (%s)", h.protocol, protocol_name(h.protocol))
	put(&f, "Header checksum", fmt.tprintf("0x%04x [%s]", h.checksum, h.is_right ? "valid" : "invalid"), h.is_right ? .Valid : .Invalid)
	put(&f, "Source address", address_text(h.from))
	put(&f, "Destination address", address_text(h.to))
	put(&f, "Options", size == 20 ? "none" : fmt.tprintf("%d bytes", size - 20))
	return f
}

@(private = "file")
ipv6_fields :: proc(h: Ipv6_Layer) -> Fields {
	h := h
	f := fields_make()
	put(&f, "Version", "6")
	putf(&f, "Traffic class", "0x%02x (DSCP %d, ECN %d)", h.class, h.class >> 2, h.class & 3)
	putf(&f, "Flow label", "0x%05x", h.flow)
	putf(&f, "Payload length", "%d bytes", h.size)
	putf(&f, "Next header", "%d (%s)", h.next, protocol_name(h.next))
	putf(&f, "Hop limit", "%d", h.hops)
	put(&f, "Source address", address_text(h.from))
	put(&f, "Destination address", address_text(h.to))
	list := make([dynamic]string, context.temp_allocator)
	for p in h.extensions[:h.extension_count] do append(&list, fmt.tprintf("%d (%s)", p, protocol_name(p)))
	put(&f, "Extension headers", len(list) == 0 ? "none" : strings.join(list[:], ", ", context.temp_allocator))
	putf(&f, "Upper protocol", "%d (%s)", h.protocol, protocol_name(h.protocol))
	return f
}

@(private = "file")
tcp_fields :: proc(t: Tcp_Layer, b: []u8, said: int) -> Fields {
	f := fields_make()
	size := part_size(t.at)
	put(&f, "Source port", port_words(t.from_port, .TCP))
	put(&f, "Destination port", port_words(t.to_port, .TCP))
	putf(&f, "Sequence number", "%d", t.sequence)
	putf(&f, "Acknowledgment", "%d", t.acknowledged)
	putf(&f, "Data offset", "%d bytes (%d words)", size, size / 4)
	put(&f, "Flags", with_flags(t.flags, 3, TCP_FLAGS))
	putf(&f, "Window", "%d", t.window)
	putf(&f, "Checksum", "0x%04x", t.checksum)
	putf(&f, "Urgent pointer", "%d", t.urgent)
	options := size > 20 ? tcp_options(part_bytes(b, {t.at.from + 20, t.at.to})) : nil
	put(&f, "Options", len(options) == 0 ? "none" : strings.join(options, ", ", context.temp_allocator))
	putf(&f, "Payload length", "%d bytes", said)
	return f
}

tcp_options :: proc(b: []u8) -> []string {
	list := make([dynamic]string, context.temp_allocator)
	number :: proc(b: []u8) -> (n: u32) { for v in b do n = n << 8 | u32(v); return }
	rest := b
	for len(rest) > 0 {
		kind := rest[0]
		if kind == 0 { append(&list, "End of options"); break }
		if kind == 1 { append(&list, "NOP"); rest = rest[1:]; continue }
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) do break
		v := rest[2:rest[1]]
		rest = rest[2 + len(v):]
		switch {
		case kind == 2 && len(v) >= 2: append(&list, fmt.tprintf("MSS = %d", number(v[:2])))
		case kind == 3 && len(v) >= 1: append(&list, fmt.tprintf("Window scale = %d (×%d)", v[0], 1 << uint(min(v[0], 14))))
		case kind == 4: append(&list, "SACK permitted")
		case kind == 5: append(&list, fmt.tprintf("SACK (%d blocks)", len(v) / 8))
		case kind == 8 && len(v) >= 8: append(&list, fmt.tprintf("Timestamps val=%d ecr=%d", number(v[:4]), number(v[4:8])))
		case: append(&list, fmt.tprintf("Option kind %d, %d bytes", kind, len(v) + 2))
		}
	}
	return list[:]
}

// ── Bytes ──

HEX_BYTES_MAX :: 16_384 // of one packet. Nobody reads further

Hex_Row :: struct { offset: int, bytes: []u8 }

hex_row_count :: proc(bytes: []u8) -> int { return (min(len(bytes), HEX_BYTES_MAX) + 15) / 16 }

hex_row :: proc(bytes: []u8, row: int) -> Hex_Row {
	from := clamp(16 * row, 0, len(bytes))
	return {from, bytes[from:min(from + 16, len(bytes))]}
}

// Lines stay lines. What isn't a letter becomes a dot.
ascii_text :: proc(bytes: []u8) -> string {
	b := strings.builder_make(0, len(bytes), context.temp_allocator)
	for c in bytes do switch c {
	case '\r':
	case '\n', '\t', 0x20 ..< 0x7f: strings.write_byte(&b, c)
	case: strings.write_byte(&b, '.')
	}
	return strings.to_string(b)
}

// ── In plain words ──

// What one packet does for its connection, instead of its ports, flags and sequence numbers.
words_packet :: proc(l: ^Packet_Layers, bytes: []u8) -> string {
	// Whatever it seems to say, some of it is wrong.
	if packet_is_damaged(l) do return "Arrived damaged"
	if text := words_alone(l, bytes); text != "" do return text
	said := part_bytes(bytes, l.payload)
	if q := l.lookup; q != nil {
		name := visible(q.name, 253)
		if name == "" do return q.is_response ? "Answers a lookup" : "Looks something up"
		if !q.is_response do return fmt.tprintf("Looks up %s", name)
		places := make([dynamic]string, context.temp_allocator)
		for a in q.answers do if len(places) < 2 && (a.kind == "A" || a.kind == "AAAA") do append(&places, visible(a.value, 253))
		if len(places) == 0 do return fmt.tprintf("Answers for %s", name)
		return fmt.tprintf("%s is at %s", name, strings.join(places[:], " and ", context.temp_allocator))
	}
	if l.web_line != "" do return l.web_line
	if l.hello != nil do return l.hello.name != "" ? fmt.tprintf("Says hello, asks for %s", visible(l.hello.name, 253)) : "Says hello"
	if t, ok := l.transport.(Tcp_Layer); ok {
		switch {
		case t.flags & TCP_RST != 0: return "Cuts the connection off"
		case t.flags & TCP_SYN != 0: return t.flags & TCP_ACK != 0 ? "Agrees to connect" : "Asks to connect"
		case len(said) == 0: return t.flags & TCP_FIN != 0 ? "Is done sending" : "Confirms what arrived"
		}
	}
	if len(said) == 0 do return "Nothing inside"
	// The first bytes of a TLS record: its type, then a version that starts with 3.
	if len(said) > 5 && said[1] == 3 do switch said[0] {
	case 0x17: return "Encrypted data"
	case 0x16: return said[5] == 2 ? "Answers the hello" : "Agrees on encryption"
	case 0x15: return "Ends the encryption"
	case 0x14: return "Switches to encryption"
	}
	return l.quic != nil ? "Encrypted data" : "Data"
}

// What isn't part of anyone's connection: devices finding each other, and Wi-Fi itself.
@(private = "file")
words_alone :: proc(l: ^Packet_Layers, bytes: []u8) -> string {
	switch t in l.transport {
	case Tcp_Layer, Udp_Layer: return ""
	case Icmp_Layer:
		switch int(t.kind) + (t.is_v6 ? 1_000 : 0) {
		case 8, 1_128: return "Asks whether it’s there"
		case 0, 1_129: return "Says it’s there"
		case 3, 1_001: return "Says it couldn’t be delivered"
		case 11, 1_003: return "Says it took too long to arrive"
		case 1_002: return "Says it was too big to pass"
		case 1_133: return "Asks for a router"
		case 1_134: return "Says it is a router"
		case 1_135: return "Asks who has an address"
		case 1_136: return "Says which address it has"
		}
		return fmt.tprintf(t.is_v6 ? "ICMPv6 message %d" : "ICMP message %d", t.kind)
	case Fragment: return "Part of a larger packet"
	case Other_Transport: return protocol_name(t.protocol)
	}
	#partial switch n in l.network {
	case Arp_Layer:
		if n.operation != 1 do return fmt.tprintf("%s is at %s", address_text(n.sender_ip), mac_text(n.sender))
		return fmt.tprintf(n.sender_ip == n.target_ip ? "Says it has %s" : "Asks who has %s", address_text(n.target_ip))
	case Other_Network: return "Not internet traffic"
	}
	if w, ok := l.wifi.?; ok {
		if w.flags & WIFI_PROTECTED != 0 do return "Encrypted data"
		name := network_name(l, bytes)
		return name != "" ? fmt.tprintf("%s for %s", wifi_kind_words(w), name) : wifi_kind_words(w)
	}
	return packet_note_words(l)
}

// The other side sent it. By the port, because the next connection may go to another address.
packet_is_received :: proc(l: ^Packet_Layers, f: ^Flow) -> bool {
	e, ok := packet_ends(l)
	port := capture_service_port(f)
	if ok && port > 0 && (e.from_port == port) != (e.to_port == port) do return f.is_inbound ? e.to_port == port : e.from_port == port
	#partial switch n in l.network {
	case Ipv4_Layer: return n.from == f.remote
	case Ipv6_Layer: return n.from == f.remote
	}
	return false
}
