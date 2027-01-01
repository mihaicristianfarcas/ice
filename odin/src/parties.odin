package ice

import "core:strings"

// Who opened a connection and where it went, the way a person would name them. Texts here are parts of what came in, or
// live until the end of the frame.

App_Party :: struct {
	id, name:  string,
	is_system: bool,
	icon:      ^Icon,
}

// Parts of the system share one line.
SYSTEM_ID :: "system"

// Helpers belong to their app. The place on disk is what counts, never the name: something that calls itself Safari in
// /tmp must not merge with the real one.
app_of :: proc(p: ^Program) -> App_Party {
	path := p.path
	if path == "" do return {strings.concatenate({"name:", p.name}, context.temp_allocator), p.name, p.is_system, p.icon}
	when ODIN_OS == .Darwin {
		// A Windows program runs inside Wine's file, so the path names Wine and not the program.
		if len(p.name) > 4 && strings.equal_fold(p.name[len(p.name) - 4:], ".exe") {
			return {strings.concatenate({path, "#", p.name}, context.temp_allocator), p.name[:len(p.name) - 4], false, p.icon}
		}
		if strings.contains(path, "com.apple.WebKit.Networking") do return {"webkit", "Safari and web views", false, p.icon}
		if !p.is_system {
			if at := strings.index(path, ".app/"); at >= 0 do return {path[:at + 4], p.name, false, p.icon}
		}
	}
	return {path, app_name_tidy(p.name), p.is_system, p.icon}
}

// "io.tailscale.ipn.macsys.network" is Tailscale, "com.apple.geod" is geod.
app_name_tidy :: proc(name: string) -> string {
	if strings.count(name, ".") < 2 do return name
	start := strings.index_byte(name, '.')
	switch name[:start] { case "com", "io", "org", "net", "dev", "app": case: return name }
	rest := name[start + 1:]
	end := strings.index_byte(rest, '.')
	if end <= 0 || end == len(rest) - 1 do return name
	if rest[:end] != "apple" do return words_capital(rest[:end])
	tidy, _ := strings.replace_all(rest[end + 1:], ".", " ", context.temp_allocator)
	return tidy
}

Site_Party :: struct { id, name: string }

site_of :: proc(f: ^Flow) -> Site_Party {
	t := context.temp_allocator
	if address_is_loopback(f.remote) do return {"here", words_capital(THIS_COMPUTER)}
	if address_is_shared(f.remote) || strings.has_suffix(f.host, ".ts.net") do return {"tailnet", "Your Tailscale network"}
	if address_is_nearby(f.remote) || strings.has_suffix(f.host, ".local") do return {"lan", "Your local network"}
	if f.host != "" {
		site := registrable_domain(f.host)
		return {strings.concatenate({"site:", site}, t), site}
	}
	if f.owner.organization != "" do return {strings.concatenate({"org:", f.owner.organization}, t), f.owner.organization}
	ip := address_text(f.remote)
	return {strings.concatenate({"ip:", ip}, t), ip}
}

// "r3---sn-abc.googlevideo.com" is googlevideo.com, "news.bbc.co.uk" is bbc.co.uk.
registrable_domain :: proc(host: string) -> string {
	last := strings.last_index_byte(host, '.')
	if last < 0 do return host
	second := strings.last_index_byte(host[:last], '.')
	if second < 0 do return host
	takes_three := false
	if len(host) - last - 1 == 2 {
		switch host[second + 1:last] {
		case "co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "in": takes_three = true
		}
	}
	if !takes_three do return host[second + 1:]
	third := strings.last_index_byte(host[:second], '.')
	return third < 0 ? host : host[third + 1:]
}

// What a warning means depends on how loud it is. Most apps use a port of their own or a bare address now and then. A list
// that holds half of what runs is a list nobody reads, so those only stand on the connection itself.
is_worth_a_look :: proc(flag: Flag, f: ^Flow) -> bool {
	switch flag {
	case .Odd_Place: return true
	case .On_Schedule: return finding_severity(f, flag) >= .Warning && !is_own_schedule(f)
	case .Sent_More: return finding_severity(f, flag) == .Serious || f.out >= 100_000_000
	case .Not_Encrypted, .Bare_Address, .Unusual_Port, .First_Time, .Tracker, .Downloaded, .Ad_Hoc, .Rule_Matched:
		return finding_severity(f, flag) == .Serious
	case .Unsigned, .Harmful, .Secret_Sent, .Private_Lookups, .Lookup_Tunnel, .Odd_Name, .File_Changed, .Odd_Greeting, .Odd_Certificate, .Just_Made, .Hidden_Name, .Around_VPN, .Injected:
		return finding_severity(f, flag) >= .Warning
	}
	return false
}

// Parts of the system call their maker like clockwork, on some computers every minute. On macOS all of that goes to Apple's own
// network, and the address decides, not the name, which any program can claim. The others call many places.
@(private = "file")
is_own_schedule :: proc(f: ^Flow) -> bool {
	return app_of(f.program).is_system && (ODIN_OS != .Darwin || f.owner.asn == ASN_APPLE)
}

// Which of several warnings is worth a row's few words. The more, the rarer.
finding_weight :: proc(f: ^Flow, flag: Flag) -> int {
	rarity := 6
	#partial switch flag {
	case .Downloaded: rarity = 0
	case .Ad_Hoc: rarity = 1
	case .Unusual_Port: rarity = 2
	case .Sent_More: rarity = 3
	case .Not_Encrypted: rarity = 4
	case .Bare_Address: rarity = 5
	}
	return int(finding_severity(f, flag)) * 10 + rarity
}

finding_title :: proc(f: ^Flow, flag: Flag) -> string {
	for x in f.findings do if x.flag == flag do return x.title
	return ""
}

// Which warnings call for a look, and on whom. The program that looks names up for everyone isn't to blame for what an app
// asked it. Lives until the end of the call from outside.
Blame :: map[string]bool

blame_make :: proc(flows: []^Flow) -> Blame {
	b := make(Blame, context.temp_allocator)
	for f in flows do if f.flags != {} && !flow_is_lookup(f) do for flag in f.flags do if is_worth_a_look(flag, f) do b[blame_key(flag, f)] = true
	return b
}

is_to_blame :: proc(b: Blame, flag: Flag, f: ^Flow) -> bool {
	return is_worth_a_look(flag, f) && !(flow_is_lookup(f) && blame_key(flag, f) in b)
}

// The same for a lookup and for the connection it led to.
blame_key :: proc(flag: Flag, f: ^Flow) -> string {
	name := flow_destination(f)
	if flow_is_lookup(f) do name = f.question != nil ? f.question.name : ""
	return strings.concatenate({flag_code(flag), "|", name}, context.temp_allocator)
}

finding_severity :: proc(f: ^Flow, flag: Flag) -> Severity {
	for x in f.findings do if x.flag == flag do return x.severity
	return .Note
}
