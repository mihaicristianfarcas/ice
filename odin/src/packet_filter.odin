package ice

import "base:runtime"
import "core:fmt"
import "core:strconv"
import "core:strings"
import "core:unicode"
import "core:unicode/utf8"

// The words that choose packets in the list, like `tls.sni contains example && tcp.port == 443`. Whoever types something that
// isn't such a question just searches for it. It has nothing to do with the filter of a recording, which the kernel reads.

Packet_Filter :: struct {
	kind:  Filter_Kind,
	text:  string, // what is searched for, in small letters. Owned
	nodes: [dynamic]Filter_Node,
	root:  int,
}
Filter_Kind :: enum u8 { Everything, Text, Question }

Filter_Step :: enum u8 { Is, Compare, Not, And, Or }
Filter_Compare :: enum u8 { Equal, Not_Equal, More, At_Least, Less, At_Most, Contains }

Filter_Node :: struct {
	step:        Filter_Step,
	compare:     Filter_Compare,
	term:        Filter_Term,
	left, right: int, // nodes. `Not` has only a left one
	value:       string, // owned
	folded:      string, // the same in small letters, owned
	number:      i64,
	address:     Address,
	is_number:   bool,
	is_address:  bool,
}

// The first ones are true or not, the last ones have a value, and those between are both.
Filter_Term :: enum u8 {
	Tcp, Udp, Dns, Tls, Quic, Http, Http2, Grpc, Icmp, Arp, Wifi, Wlan, Ipv4, Ipv6, Vlan, Badfcs, Pktap,
	Tcp_Syn, Tcp_Ack, Tcp_Fin, Tcp_Rst, Tcp_Psh, Dns_Resp,
	Ip_Addr, Ip_Src, Ip_Dst, Ip_Ttl, Ip_Proto, Tcp_Port, Tcp_Srcport, Tcp_Dstport, Tcp_Flags, Udp_Port, Udp_Srcport, Udp_Dstport,
	Dns_Name, Dns_Qr, Tls_Sni, Tls_Alpn, Tls_Ja4, Tls_Version, Http_Line, Quic_Version, Wlan_Ssid, Wlan_Bssid,
	Eth_Addr, Eth_Src, Eth_Dst, Proc_Name, Proc_Pid, Frame_Len, Proto, Info,
}
@(private = "file")
LAST_PREDICATE :: Filter_Term.Dns_Resp
@(private = "file")
FIRST_FIELD :: Filter_Term.Tcp_Syn

@(rodata)
FILTER_TERMS := [Filter_Term]string{
	.Tcp = "tcp", .Udp = "udp", .Dns = "dns", .Tls = "tls", .Quic = "quic", .Http = "http", .Http2 = "http2", .Grpc = "grpc",
	.Icmp = "icmp", .Arp = "arp", .Wifi = "wifi", .Wlan = "wlan", .Ipv4 = "ipv4", .Ipv6 = "ipv6", .Vlan = "vlan", .Badfcs = "badfcs", .Pktap = "pktap",
	.Tcp_Syn = "tcp.syn", .Tcp_Ack = "tcp.ack", .Tcp_Fin = "tcp.fin", .Tcp_Rst = "tcp.rst", .Tcp_Psh = "tcp.psh", .Dns_Resp = "dns.resp",
	.Ip_Addr = "ip.addr", .Ip_Src = "ip.src", .Ip_Dst = "ip.dst", .Ip_Ttl = "ip.ttl", .Ip_Proto = "ip.proto",
	.Tcp_Port = "tcp.port", .Tcp_Srcport = "tcp.srcport", .Tcp_Dstport = "tcp.dstport", .Tcp_Flags = "tcp.flags",
	.Udp_Port = "udp.port", .Udp_Srcport = "udp.srcport", .Udp_Dstport = "udp.dstport",
	.Dns_Name = "dns.qry.name", .Dns_Qr = "dns.qr", .Tls_Sni = "tls.sni", .Tls_Alpn = "tls.alpn", .Tls_Ja4 = "tls.ja4", .Tls_Version = "tls.version",
	.Http_Line = "http.line", .Quic_Version = "quic.version", .Wlan_Ssid = "wlan.ssid", .Wlan_Bssid = "wlan.bssid",
	.Eth_Addr = "eth.addr", .Eth_Src = "eth.src", .Eth_Dst = "eth.dst", .Proc_Name = "proc.name", .Proc_Pid = "proc.pid",
	.Frame_Len = "frame.len", .Proto = "proto", .Info = "info",
}

FILTER_WORDS_MAX :: 1_000
@(private = "file")
DEEPEST :: 200 // parentheses are read one inside the other, and that takes room on the stack
@(private = "file")
TOO_LONG :: "This filter is too long"

packet_filter_free :: proc(f: ^Packet_Filter) {
	delete(f.text)
	for n in f.nodes { delete(n.value); delete(n.folded) }
	delete(f.nodes)
	f^ = {}
}

// ── Reading it ──

@(private = "file")
Token_Kind :: enum u8 { Word, Text, Number, Compare, And, Or, Not, Open, Close }
@(private = "file")
Token :: struct { kind: Token_Kind, compare: Filter_Compare, text: string }

// `problem` says what is wrong with it, and lives as long as the call from outside. Then the filter lets everything through.
packet_filter_compile :: proc(text: string) -> (f: Packet_Filter, problem: string) {
	question := strings.trim_space(text)
	tokens: []Token
	tokens, problem = tokens_read(question)
	if problem != "" || len(tokens) == 0 do return
	has_syntax := false
	for t in tokens {
		if t.kind == .Text || t.kind == .Number do continue
		if t.kind == .Word do term_of(t.text) or_continue
		has_syntax = true
	}
	if !has_syntax {
		searched := len(tokens) == 1 && tokens[0].kind == .Text ? tokens[0].text : question
		if searched != "" do f.kind, f.text = .Text, strings.to_lower(searched)
		return
	}
	r := Reader{tokens = tokens}
	root, ok := read_or(&r, 0)
	if ok && r.at < len(tokens) do _, ok = fail(&r, "Unexpected token near '%s'", token_text(tokens[r.at]))
	f = {.Question, "", r.nodes, root}
	if !ok do packet_filter_free(&f)
	return f, r.problem
}

@(private = "file")
term_of :: proc(word: string) -> (term: Filter_Term, ok: bool) {
	for name, t in FILTER_TERMS do if strings.equal_fold(name, word) do return t, true
	return
}

@(private = "file")
tokens_read :: proc(text: string) -> (tokens: []Token, problem: string) {
	list := make([dynamic]Token, context.temp_allocator)
	rest := text
	for rest != "" {
		if len(list) == FILTER_WORDS_MAX do return nil, TOO_LONG
		c, size := utf8.decode_rune_in_string(rest)
		if unicode.is_space(c) { rest = rest[size:]; continue }
		two := rest[:min(2, len(rest))]
		switch {
		case two == "&&": append(&list, Token{kind = .And}); rest = rest[2:]
		case two == "||": append(&list, Token{kind = .Or}); rest = rest[2:]
		case two == "==": append(&list, Token{kind = .Compare, compare = .Equal}); rest = rest[2:]
		case two == "!=": append(&list, Token{kind = .Compare, compare = .Not_Equal}); rest = rest[2:]
		case two == ">=": append(&list, Token{kind = .Compare, compare = .At_Least}); rest = rest[2:]
		case two == "<=": append(&list, Token{kind = .Compare, compare = .At_Most}); rest = rest[2:]
		case c == '>': append(&list, Token{kind = .Compare, compare = .More}); rest = rest[1:]
		case c == '<': append(&list, Token{kind = .Compare, compare = .Less}); rest = rest[1:]
		case c == '(': append(&list, Token{kind = .Open}); rest = rest[1:]
		case c == ')': append(&list, Token{kind = .Close}); rest = rest[1:]
		case c == '!': append(&list, Token{kind = .Not}); rest = rest[1:]
		// Half of an operator, as anyone types it on the way to the whole.
		case c == '=' || c == '&' || c == '|': return nil, fmt.tprintf("Write %c%c instead of %c", c, c, c)
		case c == '"' || c == '\'':
			quoted := strings.builder_make(context.temp_allocator)
			at := 1
			for ; at < len(rest) && rest[at] != u8(c); at += 1 {
				if rest[at] == '\\' && at + 1 < len(rest) do at += 1
				strings.write_byte(&quoted, rest[at])
			}
			if at >= len(rest) do return nil, "Unterminated quoted string"
			append(&list, Token{kind = .Text, text = strings.to_string(quoted)})
			rest = rest[at + 1:]
		case:
			end := len(rest)
			for r, i in rest do if unicode.is_space(r) || strings.contains_rune("()!=<>&|", r) { end = i; break }
			append(&list, token_word(rest[:end]))
			rest = rest[end:]
		}
	}
	return list[:], ""
}

@(private = "file")
token_word :: proc(word: string) -> Token {
	COMPARES := [?]struct { word: string, compare: Filter_Compare }{
		{"contains", .Contains}, {"eq", .Equal}, {"ne", .Not_Equal}, {"gt", .More}, {"ge", .At_Least}, {"lt", .Less}, {"le", .At_Most},
	}
	for c in COMPARES do if strings.equal_fold(word, c.word) do return {kind = .Compare, compare = c.compare}
	switch {
	case strings.equal_fold(word, "and"): return {kind = .And}
	case strings.equal_fold(word, "or"): return {kind = .Or}
	case strings.equal_fold(word, "not"): return {kind = .Not}
	}
	for c in transmute([]u8)word do if c < '0' || c > '9' do return {kind = .Word, text = word}
	return {kind = .Number, text = word}
}

@(private = "file")
token_text :: proc(t: Token) -> string {
	switch t.kind {
	case .Word, .Text, .Number: return t.text
	case .And: return "&&"
	case .Or: return "||"
	case .Not: return "!"
	case .Open: return "("
	case .Close: return ")"
	case .Compare:
		SIGNS := [Filter_Compare]string{.Equal = "==", .Not_Equal = "!=", .More = ">", .At_Least = ">=", .Less = "<", .At_Most = "<=", .Contains = "contains"}
		return SIGNS[t.compare]
	}
	return ""
}

@(private = "file")
Reader :: struct { tokens: []Token, at: int, nodes: [dynamic]Filter_Node, problem: string }

@(private = "file")
fail :: proc(r: ^Reader, format: string, arguments: ..any) -> (node: int, ok: bool) {
	r.problem = fmt.tprintf(format, ..arguments)
	return
}

@(private = "file")
node_add :: proc(r: ^Reader, n: Filter_Node) -> int {
	append(&r.nodes, n)
	return len(r.nodes) - 1
}

@(private = "file")
is_next :: proc(r: ^Reader, kind: Token_Kind) -> bool {
	if r.at >= len(r.tokens) || r.tokens[r.at].kind != kind do return false
	r.at += 1
	return true
}

@(private = "file")
read_or :: proc(r: ^Reader, depth: int) -> (node: int, ok: bool) {
	node = read_and(r, depth) or_return
	for is_next(r, .Or) {
		right := read_and(r, depth) or_return
		node = node_add(r, {step = .Or, left = node, right = right})
	}
	return node, true
}

@(private = "file")
read_and :: proc(r: ^Reader, depth: int) -> (node: int, ok: bool) {
	node = read_one(r, depth) or_return
	for is_next(r, .And) {
		right := read_one(r, depth) or_return
		node = node_add(r, {step = .And, left = node, right = right})
	}
	return node, true
}

@(private = "file")
read_one :: proc(r: ^Reader, depth: int) -> (node: int, ok: bool) {
	if depth > DEEPEST do return fail(r, TOO_LONG)
	if is_next(r, .Not) {
		inner := read_one(r, depth + 1) or_return
		return node_add(r, {step = .Not, left = inner}), true
	}
	if is_next(r, .Open) {
		node = read_or(r, depth + 1) or_return
		if !is_next(r, .Close) do return fail(r, "Missing closing ')'")
		return node, true
	}
	if r.at >= len(r.tokens) do return fail(r, "Expected expression")
	word := r.tokens[r.at]
	if word.kind != .Word do return fail(r, "Unexpected '%s'", token_text(word))
	r.at += 1
	term, is_known := term_of(word.text)
	if r.at >= len(r.tokens) || r.tokens[r.at].kind != .Compare {
		if !is_known do return fail(r, "Unknown filter term '%s'", word.text)
		return node_add(r, {step = .Is, term = term}), true
	}
	if !is_known || term < FIRST_FIELD do return fail(r, "Unknown field '%s'", word.text)
	compare := r.tokens[r.at].compare
	r.at += 1
	if r.at >= len(r.tokens) do return fail(r, "Missing value after operator for '%s'", word.text)
	value := r.tokens[r.at]
	if value.kind != .Word && value.kind != .Text && value.kind != .Number do return fail(r, "Expected value after operator, got '%s'", token_text(value))
	r.at += 1
	n := Filter_Node{step = .Compare, compare = compare, term = term, value = strings.clone(value.text), folded = strings.to_lower(value.text)}
	if !strings.contains(value.text, "_") do n.number, n.is_number = strconv.parse_i64(value.text, 10)
	n.address, n.is_address = address_parse(value.text)
	return node_add(r, n), true
}

// ── Asking it ──

packet_filter_matches :: proc(f: ^Packet_Filter, row: ^Packet_Row) -> bool {
	switch f.kind {
	case .Everything: return true
	case .Question: return node_matches(f, f.root, row)
	case .Text:
		s := &row.summary
		for text in ([5]string{s.kind, s.from, s.to, s.info, s.program}) do if contains_folded(text, f.text) do return true
		if row.layers.hello != nil && contains_folded(row.layers.hello.name, f.text) do return true
		return contains_folded(network_of(row), f.text)
	}
	return false
}

@(private = "file")
network_of :: proc(row: ^Packet_Row) -> string {
	m, ok := row.layers.management.?
	if !ok do return ""
	e := wifi_elements(part_bytes(row.bytes, m.elements))
	return wifi_name(&e)
}

@(private = "file")
node_matches :: proc(f: ^Packet_Filter, at: int, row: ^Packet_Row) -> bool {
	n := &f.nodes[at]
	switch n.step {
	case .And: return node_matches(f, n.left, row) && node_matches(f, n.right, row)
	case .Or: return node_matches(f, n.left, row) || node_matches(f, n.right, row)
	case .Not: return !node_matches(f, n.left, row)
	case .Is: return term_is(n.term, row)
	case .Compare: return term_compares(n, row)
	}
	return false
}

@(private = "file")
term_is :: proc(term: Filter_Term, row: ^Packet_Row) -> bool {
	l := &row.layers
	#partial switch term {
	case .Tcp: _, ok := l.transport.(Tcp_Layer); return ok
	case .Udp: _, ok := l.transport.(Udp_Layer); return ok
	case .Icmp: _, ok := l.transport.(Icmp_Layer); return ok
	case .Arp: _, ok := l.network.(Arp_Layer); return ok
	case .Ipv4: _, ok := l.network.(Ipv4_Layer); return ok
	case .Ipv6: _, ok := l.network.(Ipv6_Layer); return ok
	case .Dns: return l.lookup != nil
	case .Tls: return l.hello != nil
	case .Quic: return l.quic != nil
	case .Http: return l.is_web
	case .Http2: return strings.has_prefix(l.web_line, "HTTP/2")
	case .Grpc: return strings.contains(l.web_line, "gRPC")
	case .Wifi, .Wlan: return l.wifi != nil
	case .Vlan: e, ok := l.ethernet.?; return ok && e.has_vlan
	case .Badfcs: return packet_is_damaged(l)
	case .Pktap: return l.pktap != nil
	}
	values, count := term_numbers(term, row)
	if term <= LAST_PREDICATE do return count > 0 && values[0] == 1
	return count > 0 || len(term_texts(term, row)) > 0
}

@(private = "file")
term_compares :: proc(n: ^Filter_Node, row: ^Packet_Row) -> bool {
	numbers, count := term_numbers(n.term, row)
	if count > 0 && n.is_number {
		for v in numbers[:count] {
			switch n.compare {
			case .Equal: if v == n.number do return true
			case .Not_Equal: if v != n.number do return true
			case .More: if v > n.number do return true
			case .At_Least: if v >= n.number do return true
			case .Less: if v < n.number do return true
			case .At_Most: if v <= n.number do return true
			case .Contains:
				text: [24]u8
				if strings.contains(strconv.write_int(text[:], v, 10), n.value) do return true
			}
		}
		return false
	}
	// An address is a number too, however it is written, and comparing it as one takes no text.
	if n.is_address && n.term >= .Ip_Addr && n.term <= .Ip_Dst && (n.compare == .Equal || n.compare == .Not_Equal) {
		from, to, ok := addresses_of(row)
		is_one := ok && (n.term != .Ip_Dst && from == n.address || n.term != .Ip_Src && to == n.address)
		return is_one == (n.compare == .Equal)
	}
	texts := term_texts(n.term, row)
	if n.compare == .Not_Equal {
		for t in texts do if strings.equal_fold(t, n.value) do return false
		return true
	}
	for t in texts {
		switch n.compare {
		case .Equal: if strings.equal_fold(t, n.value) do return true
		case .Contains: if contains_folded(t, n.folded) do return true
		case .More: if compare_natural(t, n.value) > 0 do return true
		case .At_Least: if compare_natural(t, n.value) >= 0 do return true
		case .Less: if compare_natural(t, n.value) < 0 do return true
		case .At_Most: if compare_natural(t, n.value) <= 0 do return true
		case .Not_Equal:
		}
	}
	return false
}

@(private = "file")
addresses_of :: proc(row: ^Packet_Row) -> (from, to: Address, ok: bool) {
	#partial switch n in row.layers.network {
	case Ipv4_Layer: return n.from, n.to, true
	case Ipv6_Layer: return n.from, n.to, true
	}
	return
}

@(private = "file")
term_numbers :: proc(term: Filter_Term, row: ^Packet_Row) -> (v: [2]i64, count: int) {
	l := &row.layers
	#partial switch term {
	case .Frame_Len: return {i64(row.size), 0}, 1
	case .Ip_Ttl, .Ip_Proto:
		#partial switch n in l.network {
		case Ipv4_Layer: return {i64(term == .Ip_Ttl ? n.ttl : n.protocol), 0}, 1
		case Ipv6_Layer: return {i64(term == .Ip_Ttl ? n.hops : n.protocol), 0}, 1
		}
	case .Tcp_Port, .Tcp_Srcport, .Tcp_Dstport, .Tcp_Flags, .Tcp_Syn, .Tcp_Ack, .Tcp_Fin, .Tcp_Rst, .Tcp_Psh:
		t := l.transport.(Tcp_Layer) or_break
		flag: u16
		#partial switch term {
		case .Tcp_Port: return {i64(t.from_port), i64(t.to_port)}, 2
		case .Tcp_Srcport: return {i64(t.from_port), 0}, 1
		case .Tcp_Dstport: return {i64(t.to_port), 0}, 1
		case .Tcp_Flags: return {i64(t.flags), 0}, 1
		case .Tcp_Syn: flag = TCP_SYN
		case .Tcp_Ack: flag = TCP_ACK
		case .Tcp_Fin: flag = TCP_FIN
		case .Tcp_Rst: flag = TCP_RST
		case .Tcp_Psh: flag = TCP_PSH
		}
		return {i64(t.flags & flag != 0), 0}, 1
	case .Udp_Port, .Udp_Srcport, .Udp_Dstport:
		u := l.transport.(Udp_Layer) or_break
		if term == .Udp_Port do return {i64(u.from_port), i64(u.to_port)}, 2
		return {i64(term == .Udp_Srcport ? u.from_port : u.to_port), 0}, 1
	case .Proc_Pid:
		if row.pid != 0 do return {i64(row.pid), 0}, 1
		if p, ok := l.pktap.?; ok do return {i64(p.pid), 0}, 1
	case .Dns_Qr, .Dns_Resp: if l.lookup != nil do return {i64(l.lookup.is_response), 0}, 1
	}
	return
}

@(private = "file")
term_texts :: proc(term: Filter_Term, row: ^Packet_Row) -> []string {
	list :: proc(texts: ..string) -> []string {
		kept := make([dynamic]string, 0, len(texts), context.temp_allocator)
		for t in texts do if t != "" do append(&kept, t)
		return kept[:]
	}
	l := &row.layers
	#partial switch term {
	case .Ip_Addr, .Ip_Src, .Ip_Dst:
		from, to, ok := addresses_of(row)
		if !ok do return nil
		return list(term != .Ip_Dst ? address_text(from) : "", term != .Ip_Src ? address_text(to) : "")
	case .Dns_Name: if l.lookup != nil do return list(l.lookup.name)
	case .Tls_Sni: if l.hello != nil do return list(l.hello.name)
	case .Tls_Alpn: if l.hello != nil do return l.hello.protocols
	case .Tls_Ja4: if l.hello != nil do return list(l.hello.ja4)
	case .Tls_Version: if l.hello != nil do return list(l.hello.version)
	case .Http_Line: return list(l.web_line)
	case .Quic_Version:
		q, ok := l.quic.?
		if !ok || q.kind == .Protected do return nil
		return list(fmt.tprintf("0x%08x", q.version), q.version == 1 ? "v1" : q.version == QUIC_V2 ? "v2" : fmt.tprintf("%d", q.version))
	case .Wlan_Ssid: return list(network_of(row))
	case .Wlan_Bssid:
		w := l.wifi.? or_break
		if m, ok := wifi_station(w); ok do return list(mac_text(m))
	case .Eth_Addr, .Eth_Src, .Eth_Dst:
		e := l.ethernet.? or_break
		return list(term != .Eth_Dst ? mac_text(e.from) : "", term != .Eth_Src ? mac_text(e.to) : "")
	case .Proc_Name:
		if row.program != "" do return list(row.program)
		if p, ok := l.pktap.?; ok do return list(string(part_bytes(row.bytes, p.program)), string(part_bytes(row.bytes, p.helper)))
	case .Proto: return list(row.summary.kind)
	case .Info: return list(row.summary.info)
	}
	return nil
}

// `needle` is in small letters already.
contains_folded :: proc(text, needle: string) -> bool {
	if needle == "" do return true
	if len(needle) > len(text) do return false
	for c in transmute([]u8)needle do if c >= 0x80 {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		return strings.contains(strings.to_lower(text, context.temp_allocator), needle)
	}
	small :: #force_inline proc(c: u8) -> u8 { return c >= 'A' && c <= 'Z' ? c + 32 : c }
	next: for at in 0 ..= len(text) - len(needle) {
		for i in 0 ..< len(needle) do if small(text[at + i]) != needle[i] do continue next
		return true
	}
	return false
}

// As a person sorts: 10 comes after 9, and large letters count like small ones. Less than 0: `a` comes first.
compare_natural :: proc(a, b: string) -> int {
	is_digit :: proc(c: u8) -> bool { return c >= '0' && c <= '9' }
	digits :: proc(s: string) -> (number, rest: string) {
		n := 0
		for n < len(s) && is_digit(s[n]) do n += 1
		return strings.trim_left(s[:n], "0"), s[n:]
	}
	a, b := a, b
	for a != "" && b != "" {
		if is_digit(a[0]) && is_digit(b[0]) {
			x, y: string
			x, a = digits(a)
			y, b = digits(b)
			if len(x) != len(y) do return len(x) - len(y)
			if order := strings.compare(x, y); order != 0 do return order
			continue
		}
		x, x_size := utf8.decode_rune_in_string(a)
		y, y_size := utf8.decode_rune_in_string(b)
		x, y = unicode.to_lower(x), unicode.to_lower(y)
		if x != y do return int(x) - int(y)
		a, b = a[x_size:], b[y_size:]
	}
	return len(a) - len(b)
}
