package ice

import "core:math/rand"
import "core:strings"
import "core:testing"

@(private = "file")
event_of :: proc(name, results: string, status: u8 = 0) -> []u8 {
	b := make([dynamic]u8, context.temp_allocator)
	put :: proc(b: ^[dynamic]u8, text: string) { for c in transmute([]u8)text do append(b, c, 0); append(b, 0, 0) }
	put(&b, name)
	append(&b, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, status, 0, 0, 0)
	put(&b, results)
	return b[:]
}

@(test)
what_windows_writes_about_a_lookup_leads_from_the_name_to_its_addresses :: proc(t: ^testing.T) {
	q, ok := lookup_event_read(event_of("WWW.Example.com", "type:  5 edge.example.net;::ffff:198.51.100.7;2001:db8::7;"))
	testing.expect(t, ok)
	testing.expect_value(t, q.name, "www.example.com")
	lookups := lookups_make()
	defer lookups_free(&lookups)
	lookups_note(&lookups, &q, {}, 0, 1_000, 7)
	for place in ([?]string{"198.51.100.7", "2001:db8::7"}) {
		a, _ := address_parse(place)
		known := lookups_find(&lookups, a, 7, 1_001)
		testing.expect(t, known != nil && known.host == "www.example.com" && len(known.aliases) == 1 && known.aliases[0] == "edge.example.net")
	}
}

@(test)
a_lookup_that_led_nowhere_says_nothing :: proc(t: ^testing.T) {
	for bytes in ([?][]u8{event_of("example.com", "198.51.100.7;", 123), event_of("example.com", ""), event_of("", "198.51.100.7;"), event_of("example.com", "type:  5 a.test;")[:40], nil}) {
		_, ok := lookup_event_read(bytes)
		testing.expect(t, !ok)
	}
}

@(test)
noise_in_an_event_of_windows_is_never_read_too_far :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 62)
	good := make([]u8, len(event_of("a.example.com", "type:  5 b.test;198.51.100.7;")))
	copy(good, event_of("a.example.com", "type:  5 b.test;198.51.100.7;"))
	defer delete(good)
	for _ in 0 ..< NOISE_ROUNDS {
		q, ok := lookup_event_read(damaged(good))
		if ok do testing.expect(t, len(q.answers) <= LOOKUP_ANSWERS_MAX)
		free_all(context.temp_allocator)
	}
}

@(test)
a_late_word_about_a_lookup_corrects_a_name_that_was_only_likely :: proc(t: ^testing.T) {
	// It opened at 1,000, and Windows tells of the lookup before it only now.
	testing.expect(t, lookup_names_open(true, true, 999.9, 1_000, 1_002))
	// That one came later, and led to another connection.
	testing.expect(t, !lookup_names_open(true, true, 1_001, 1_000, 1_002))
	// A name that is sure stays.
	testing.expect(t, !lookup_names_open(true, false, 999.9, 1_000, 1_002))
	testing.expect(t, lookup_names_open(false, false, 999.9, 1_000, 1_002))
	testing.expect(t, !lookup_names_open(false, false, 999.9, 1_000, 1_000 + NAME_LATE + 1))
}

@(test)
only_a_corrected_name_takes_the_place_of_the_one_before :: proc(t: ^testing.T) {
	f: Flow
	defer { delete(f.host); texts_free(f.cnames) }
	aliases :: proc(name: string) -> []string { a := make([]string, 1); a[0] = strings.clone(name); return a }
	flow_apply(&f, Flow_Named{host = strings.clone("plain.example"), cnames = aliases("edge.plain.example")})
	flow_apply(&f, Flow_Named{host = strings.clone("other.example"), cnames = aliases("edge.other.example")})
	testing.expect_value(t, f.host, "plain.example")
	flow_apply(&f, Flow_Named{host = strings.clone("right.example"), cnames = aliases("edge.right.example"), is_corrected = true})
	testing.expect_value(t, f.host, "right.example")
	testing.expect(t, len(f.cnames) == 1 && f.cnames[0] == "edge.right.example")
}
