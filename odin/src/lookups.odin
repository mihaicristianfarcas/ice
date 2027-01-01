package ice

import "core:hash"
import "core:strings"

// Which name led to which address, from the answers of name servers. The filter's own memory of it: one thread only.
//
// Many sites share an address, so what a program looked up itself counts more than what another one did.

LOOKUPS_MAX :: 10_000 // addresses
LOOKUP_NAMES_MAX :: 4 // for each address, of different programs
LOOKUP_ALIASES_MAX :: 16

Known_Name :: struct {
	host:    string,
	aliases: []string, // the names between the one that was asked for and the address
	app:     u64, // who asked, 0 when nobody knows
	lookup:  Lookup,
	until:   Moment,
}

@(private = "file")
Known_Names :: struct { list: [LOOKUP_NAMES_MAX]Known_Name, count: int } // the latest first

Lookups :: struct { table: Recent(Address, Known_Names) }

lookups_make :: proc() -> (l: Lookups) {
	l.table.limit = LOOKUPS_MAX
	l.table.drops = proc(_: Address, names: Known_Names) {
		names := names
		for &n in names.list[:names.count] do known_name_free(&n)
	}
	return
}

lookups_free :: proc(l: ^Lookups) { recent_free(&l.table) }

@(private = "file")
known_name_free :: proc(n: ^Known_Name) {
	delete(n.host)
	for a in n.aliases do delete(a)
	delete(n.aliases)
	n^ = {}
}

// Tells programs apart, for names only. Two that share a number share what they looked up, and nothing worse.
lookup_app :: proc(p: ^Program) -> u64 {
	if p == nil || p.path == "" && p.pid <= 0 do return 0
	// Windows writes one path in different ways, with small and large letters.
	when ODIN_OS == .Windows do if p.path != "" do return hash.fnv64a(transmute([]u8)strings.to_lower(p.path, context.temp_allocator))
	if p.path != "" do return hash.fnv64a(transmute([]u8)p.path)
	return u64(p.pid)
}

lookups_note :: proc(l: ^Lookups, answer: ^Name_Question, server: Address, asked_at, now: Moment, app: u64) {
	if !answer.is_response || answer.name == "" do return
	host := strings.to_lower(strings.trim_suffix(answer.name, "."), context.temp_allocator)
	aliases := make([dynamic]string, context.temp_allocator)
	addresses := make([dynamic]Address, context.temp_allocator)
	ttl := u32(86_400)
	outer: for a in answer.answers {
		switch a.kind {
		case "CNAME":
			alias := strings.to_lower(strings.trim_suffix(a.value, "."), context.temp_allocator)
			if alias == "" || len(aliases) >= LOOKUP_ALIASES_MAX do continue
			for known in aliases do if known == alias do continue outer
			append(&aliases, alias)
		case "A", "AAAA":
			address := address_parse(a.value) or_continue
			append(&addresses, address)
			ttl = min(ttl, a.ttl)
		case "HTTPS", "SVCB":
			// Browsers ask for this at the same time, and may use the addresses in it without asking further.
			rest := a.value
			for word in strings.fields_iterator(&rest) {
				_, _, list := strings.partition(word, "hint=")
				for text in strings.split_iterator(&list, ",") do if address, ok := address_parse(strings.trim(text, "\"")); ok do append(&addresses, address)
			}
		}
	}
	asked := asked_at > 0 ? asked_at : now
	for address in addresses {
		fresh := Known_Name{host = strings.clone(host), aliases = make([]string, len(aliases)), app = app, lookup = {asked, now, server, len(addresses)}, until = now + f64(max(60, ttl))}
		for alias, i in aliases do fresh.aliases[i] = strings.clone(alias)
		names := recent_get(&l.table, address)
		if names == nil {
			recent_add(&l.table, address, Known_Names{list = {0 = fresh}, count = 1})
			continue
		}
		// The one of the same program goes, or else the oldest.
		at := min(names.count, LOOKUP_NAMES_MAX - 1)
		for n, i in names.list[:names.count] do if n.app == app { at = i; break }
		if at < names.count do known_name_free(&names.list[at])
		else do names.count += 1
		for i := at; i > 0; i -= 1 do names.list[i] = names.list[i - 1]
		names.list[0] = fresh
	}
}

// Good until the next answer is noted. nil when nobody asked, or it was too long ago.
lookups_find :: proc(l: ^Lookups, address: Address, app: u64, now: Moment) -> ^Known_Name {
	names := recent_get(&l.table, address)
	if names == nil do return nil
	if app != 0 do for &n in names.list[:names.count] do if n.app == app && n.until > now do return &n
	for &n in names.list[:names.count] do if n.until > now do return &n
	return nil
}

// Whether a lookup that is only heard of now names a connection that is open already. One without a name takes it. A name
// that was only likely gives way when the lookup came before the connection: one after it led somewhere else.
lookup_names_open :: proc(has_name, is_likely: bool, looked_up_at, started, now: Moment) -> bool {
	if now - started > NAME_LATE do return false
	return !has_name || is_likely && looked_up_at <= started
}
