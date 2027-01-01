package ice

import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"

@(test)
the_lists_ice_comes_with_know_trackers_and_leave_what_works_alone :: proc(t: ^testing.T) {
	testing.expect(t, lists_are_sorted())
	total := 0
	for kind in List_Kind do total += list_count(kind, nil)
	testing.expect(t, total >= 200)
	is_on :: proc(host: string, want: List_Kind) -> bool { kind, _, ok := list_match(host); return ok && kind == want }
	testing.expect(t, is_on("cdn.logrocket.io", .Trackers) && is_on("API.Mixpanel.com.", .Trackers))
	testing.expect(t, is_on("watson.telemetry.microsoft.com", .Telemetry))
	testing.expect(t, is_on("cdn.doubleverify.com", .Ads))
	testing.expect(t, is_on("sub.searchmarquis.com", .Harmful))
	for safe in ([?]string{"apple.com", "icloud.com", "github.com", "cloudflare.com", "google.com", "slack.com", "zoom.us", "stripe.com", "anthropic.com", "com", "", ".", "notmixpanel.com"}) {
		_, site, ok := list_match(safe)
		testing.expectf(t, !ok, "%s is on a list for %s", safe, site)
	}
}

@(test)
harmful_wins_then_the_whole_name_then_the_readers_own_lists :: proc(t: ^testing.T) {
	own := []string{"api.mixpanel.com", "good.searchmarquis.com", "mine.test"}
	kind, site, _ := list_match("api.mixpanel.com", own)
	testing.expect(t, kind == .Own && site == "api.mixpanel.com")
	kind, site, _ = list_match("x.api.mixpanel.com", own)
	testing.expect(t, kind == .Own)
	kind, site, _ = list_match("mixpanel.com", own)
	testing.expect(t, kind == .Trackers)
	kind, _, _ = list_match("good.searchmarquis.com", own)
	testing.expect(t, kind != .Trackers)
	kind, site, _ = list_match("a.b.mine.test", own)
	testing.expect(t, kind == .Own && site == "mine.test")
}

@(test)
block_lists_in_every_usual_form :: proc(t: ^testing.T) {
	text := "\ufeff# Title\r\n0.0.0.0 One.Example # why\r\n127.0.0.1\ttwo.example three.example\n::1 localhost\n127.0.0.1 localhost.localdomain\n" +
		"||four.example^$third-party\n||five.example/ads\n!six.example\n//seven.example\n  eight.example  \nnine.example#x\n.ten.example\neleven\n" +
		"tw_elve.example\nthirteen.example fourteen.example\n10.0.0.1 fifteen.example\n:: sixteen.example\n#\n||\n||^\n   \nmünchen.example"
	sites := list_read(text)
	defer list_free(sites)
	want := []string{"eight.example", "five.example", "four.example", "nine.example", "one.example", "sixteen.example", "two.example"}
	testing.expectf(t, slice.equal(sites, want), "%v", sites)

	brought := list_read("two.example\nanother.example\nanother.example")
	defer list_free(brought)
	more, added, dropped := list_join(sites, brought)
	defer list_free(more)
	testing.expect(t, len(brought) == 2 && added == 1 && dropped == 0 && len(more) == 8 && slice.is_sorted(more))

	none := list_read("")
	testing.expect(t, len(none) == 0)
	long := list_read(strings.concatenate({strings.repeat("a", 260, context.temp_allocator), ".example"}, context.temp_allocator))
	testing.expect(t, len(long) == 0)
}

@(test)
a_list_that_is_too_long_says_what_it_left_out :: proc(t: ^testing.T) {
	b := strings.builder_make()
	defer strings.builder_destroy(&b)
	EXTRA :: 100
	for i in 0 ..< LIST_SITES_MAX + EXTRA {
		strings.write_int(&b, 10_000_000 + i)
		strings.write_string(&b, ".example\n")
	}
	started := time.tick_now()
	brought := list_read(strings.to_string(b))
	defer list_free(brought)
	sites, fresh, dropped := list_join(nil, brought)
	defer list_free(sites)
	testing.expect(t, len(sites) == LIST_SITES_MAX && fresh == LIST_SITES_MAX && dropped == EXTRA && slice.is_sorted(sites))
	testing.expect(t, time.tick_since(started) < 20 * time.Second)
}

@(test)
noise_in_a_list_only_ever_leaves_names :: proc(t: ^testing.T) {
	state: rand.Default_Random_State
	context.random_generator = noise(&state, 12)
	for _ in 0 ..< NOISE_ROUNDS {
		sites := list_read(string(damaged(transmute([]u8)string("0.0.0.0 one.example # why\n||two.example^$x\nthree.example\n"))))
		testing.expect(t, slice.is_sorted(sites))
		for s in sites do testing.expect(t, strings.index_byte(s, '.') > 0 && strings.index_any(s, " \n#^/") < 0)
		list_free(sites)
		free_all(context.temp_allocator)
	}
}
