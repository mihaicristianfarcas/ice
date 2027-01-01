package ice

import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"

@(private = "file")
LIST :: `[
	{"tag_name":"v9.0.0","body":"the Mac app"},
	{"tag_name":"odin-v0.2.0","draft":false,"prerelease":false,"published_at":"2026-12-31T09:00:00Z","html_url":"https://evil.example/","body":"Clean\u0007 notes\u202e here\r\nand more"},
	{"tag_name":"odin-v0.10.1","prerelease":false,"published_at":"2027-01-31T09:00:00Z","body":null},
	{"tag_name":"odin-v0.11.0","prerelease":true},
	{"tag_name":"odin-v0.12.0","draft":true},
	{"tag_name":"odin-v0.13.0/../../../evil"}, {"tag_name":7}, 3
]`

@(test)
the_newest_release_of_this_ice_is_found_among_all :: proc(t: ^testing.T) {
	answer := update_read(transmute([]u8)string(LIST), "0.1.0")
	defer wire_free(&answer)
	testing.expect_value(t, answer.release.version, "0.10.1")
	testing.expect_value(t, answer.release.page, "https://github.com/mihaicristianfarcas/ice/releases/tag/odin-v0.10.1")
	testing.expect(t, answer.is_newer && answer.problem == "" && answer.release.published_at == "2027-01-31" && answer.release.notes == "")
	for current in ([?]string{"0.10.1", "0.10.2", "1.0"}) {
		none := update_read(transmute([]u8)string(LIST), current)
		testing.expect(t, none == {}, current)
	}
	second, _ := strings.replace_all(LIST, "0.10.1", "0.1.0", context.temp_allocator)
	with_notes := update_read(transmute([]u8)second, "0.1.0")
	defer wire_free(&with_notes)
	testing.expect_value(t, with_notes.release.notes, "Clean notes here\nand more")
}

@(test)
versions_are_compared_as_numbers_and_nothing_else_is_one :: proc(t: ^testing.T) {
	order := [?]string{"0.1", "0.1.1", "0.2.0", "0.10", "1", "1.0.99999"}
	for a, i in order do for b, k in order {
		x, _ := version_parse(a)
		y, _ := version_parse(b)
		testing.expect_value(t, version_is_less(x, y), i < k)
	}
	for text in ([?]string{"", ".", "1.", ".1", "1.2.3.4", "1.-2", "1.2b", "100000", "v1", " 1", "1..2", "٣"}) {
		_, ok := version_parse(text)
		testing.expect(t, !ok, text)
	}
	_, ok := version_parse(VERSION)
	testing.expect(t, ok)
}

@(test)
the_next_look_is_a_day_after_the_last_try_and_only_when_it_is_wanted :: proc(t: ^testing.T) {
	NOW :: Moment(1_800_000_000)
	p := Preferences{looks_for_updates = true}
	testing.expect(t, update_begin(&p, NOW) && !update_begin(&p, NOW + 5))
	testing.expect_value(t, update_due_at(p, NOW + 60), NOW + UPDATE_EVERY)
	testing.expect_value(t, update_due_at(p, NOW + 3 * UPDATE_EVERY), NOW + 3 * UPDATE_EVERY)
	testing.expect_value(t, update_due_at(p, NOW - 1_000), NOW - 1_000) // the clock was set back
	p.looks_for_updates = false
	testing.expect_value(t, update_due_at(p, NOW + 3 * UPDATE_EVERY), 0)
}

@(test)
the_question_for_a_newer_ice_says_nothing_about_the_reader :: proc(t: ^testing.T) {
	command := update_command()
	if command == nil do return
	testing.expect(t, command[1] == "-q" && !slice.contains(command, "") && strings.has_prefix(command[len(command) - 1], "https://api.github.com/"))
	for word in command[1:] do testing.expect(t, !strings.contains(word, VERSION) && !strings.contains(strings.to_lower(word, context.temp_allocator), "odin"), word)
}

@(test)
a_broken_list_of_releases_is_only_a_sentence :: proc(t: ^testing.T) {
	for text in ([?]string{"", "{}", "[", `{"message":"API rate limit exceeded"}`, strings.repeat("[", 1_000_000, context.temp_allocator)}) {
		answer := update_read(transmute([]u8)text, "0.1.0")
		testing.expect(t, !answer.is_newer && strings.has_prefix(answer.problem, "Couldn’t read the update information."), fmt.tprint(len(text)))
		wire_free(&answer)
	}
	for round in 0 ..< NOISE_ROUNDS / 4 {
		noise := slice.clone(transmute([]u8)string(LIST), context.temp_allocator)
		for _ in 0 ..= rand.int_max(6) do noise[rand.int_max(len(noise))] = u8(rand.int_max(256))
		answer := update_read(noise[:len(noise) - (round % 3 == 0 ? rand.int_max(len(noise)) : 0)], "0.1.0")
		if answer.is_newer {
			_, ok := version_parse(answer.release.version)
			testing.expect(t, ok && strings.has_prefix(answer.release.page, "https://github.com/mihaicristianfarcas/ice/releases/tag/odin-v"))
		}
		wire_free(&answer)
		if round % 64 == 0 do free_all(context.temp_allocator)
	}
}
