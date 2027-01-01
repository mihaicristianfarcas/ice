package ice

import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:time"

// Whether there is a newer Ice. It asks GitHub for the list of releases, once a day at most and only when the reader wants
// that, and says so with a page to open.
//
// It never replaces itself. The Mac app does, because its developer's signature tells a real Ice from a false one, whoever has
// got hold of the server. Releases of this Ice have no signature, and a checksum from the same page would prove nothing.
//
// The question is the same for everybody: it has no version, no system and no name in it.

UPDATE_TAG :: "odin-v" // Tags without it are releases of the Mac app
UPDATE_EVERY :: 24 * 3_600.0
@(private = "file")
REPOSITORY :: "mihaicristianfarcas/ice"
@(private = "file")
LIST_MAX :: 4 * 1024 * 1024
@(private = "file")
NOTES_MAX :: 4_000
@(private = "file")
DEPTH_MAX :: 32

Version :: struct { major, minor, patch: int }

Release :: struct {
	version:      string,
	page:         string, // to open. Ice makes it itself, so it always leads to Ice's own releases
	published_at: string, // as "2026-12-31"
	notes:        string,
}

Update_Answer :: struct {
	is_newer: bool,
	release:  Release, // with `is_newer`
	problem:  string, // in words, "" when the question was answered
}

// "1", "1.2" or "1.2.3", and nothing else.
version_parse :: proc(text: string) -> (v: Version, ok: bool) {
	if len(text) == 0 || len(text) > 32 do return
	numbers: [3]int
	at, digits := 0, 0
	for b in transmute([]u8)text do switch b {
	case '0' ..= '9':
		numbers[at] = numbers[at] * 10 + int(b - '0')
		digits += 1
		if numbers[at] > 99_999 do return
	case '.':
		at += 1
		if at == 3 || digits == 0 do return
		digits = 0
	case: return
	}
	return {numbers[0], numbers[1], numbers[2]}, digits > 0
}

version_is_less :: proc(a, b: Version) -> bool {
	if a.major != b.major do return a.major < b.major
	if a.minor != b.minor do return a.minor < b.minor
	return a.patch < b.patch
}

// ── When ──

// The first look is a day after the first launch: whoever has just got Ice has a new one, and time to turn this off. `true`
// when the preferences changed and have to be kept.
update_begin :: proc(p: ^Preferences, now: Moment) -> bool {
	if p.update_checked_at > 0 do return false
	p.update_checked_at = now
	return true
}

// When to look by itself again, 0 for never. A day after the last try, whatever came of it: counting from the last answer would
// ask without a pause for as long as there is none. So `update_checked_at` is set before the question goes out.
update_due_at :: proc(p: Preferences, now: Moment) -> Moment {
	if !p.looks_for_updates do return 0
	// A clock that was set back mustn't put it off for years.
	if p.update_checked_at > now do return now
	return max(now, p.update_checked_at + UPDATE_EVERY)
}

// ── Asking ──

// The system's own curl: it knows whom the system trusts and how it gets out of this network. "" when there is none.
curl_path :: proc() -> string {
	when ODIN_OS == .Windows do places := [?]string{`C:\Windows\System32\curl.exe`}
	else do places := [?]string{"/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl", "/run/current-system/sw/bin/curl"}
	for place in places do if os.exists(place) do return place
	return ""
}

update_command :: proc() -> []string {
	place := curl_path()
	if place == "" do return nil
	command := make([]string, 17, context.temp_allocator)
	// -q: nobody's own settings, which could have a name or a password in them.
	copy(command, []string{
		place, "-q", "-fsS", "--proto", "=https", "--tlsv1.2", "--max-redirs", "0", "--max-time", "20", "--max-filesize", fmt.tprint(LIST_MAX),
		"-A", "Ice", "-H", "Accept-Language: *", "https://api.github.com/repos/" + REPOSITORY + "/releases?per_page=100",
	})
	return command
}

// Waits for the answer, so not on the main thread.
update_ask :: proc() -> Update_Answer {
	command := update_command()
	if command == nil do return {problem = strings.clone("Looking for updates needs curl, and it isn’t on " + THIS_COMPUTER + ".")}
	out, code := program_output(command, 25 * time.Second, LIST_MAX + 1)
	defer delete(out)
	if code != 0 do return {problem = strings.clone("The update server isn’t available right now.")}
	return update_read(out[:], VERSION)
}

// Everything in it comes from outside.
update_read :: proc(bytes: []u8, current: string) -> (answer: Update_Answer) {
	NOT_JSON :: "Couldn’t read the update information. It isn’t valid JSON."
	if len(bytes) == 0 || len(bytes) > LIST_MAX do return {problem = strings.clone("Couldn’t read the update information. The file size isn’t valid.")}
	if !is_shallow(bytes) do return {problem = strings.clone(NOT_JSON)}
	list, err := json.parse(bytes, allocator = context.temp_allocator)
	releases, is_list := list.(json.Array)
	if err != nil || !is_list do return {problem = strings.clone(NOT_JSON)}
	newest, _ := version_parse(current)
	found: json.Object
	for entry in releases {
		r := entry.(json.Object) or_continue
		tag := r["tag_name"].(json.String) or_continue
		// Not for everybody yet, or not even out.
		if is_early, _ := r["prerelease"].(json.Boolean); is_early do continue
		if is_draft, _ := r["draft"].(json.Boolean); is_draft do continue
		if !strings.has_prefix(tag, UPDATE_TAG) do continue
		version := version_parse(tag[len(UPDATE_TAG):]) or_continue
		if version_is_less(newest, version) do newest, found = version, r
	}
	if found == nil do return
	tag := found["tag_name"].(json.String)
	notes, _ := found["body"].(json.String)
	at, _ := found["published_at"].(json.String)
	return {is_newer = true, release = {
		version = strings.clone(tag[len(UPDATE_TAG):]), page = strings.concatenate({"https://github.com/" + REPOSITORY + "/releases/tag/", tag}),
		published_at = strings.clone(visible(at, 10)), notes = strings.clone(strings.trim_space(update_notes(notes))),
	}}
}

// As `visible`, but the lines stay lines.
@(private = "file")
update_notes :: proc(text: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	rest, left := text, NOTES_MAX
	for line in strings.split_lines_iterator(&rest) {
		if left <= 0 do break
		clean := visible(line, left)
		strings.write_string(&b, clean)
		strings.write_byte(&b, '\n')
		left -= strings.rune_count(clean) + 1
	}
	return strings.to_string(b)
}

// The parser goes one call deeper for each bracket, and a list of nothing but brackets would lead it off its stack.
@(private = "file")
is_shallow :: proc(bytes: []u8) -> bool {
	depth := 0
	is_text, is_escaped: bool
	for b in bytes do switch {
	case is_escaped: is_escaped = false
	case is_text && b == '\\': is_escaped = true
	case b == '"': is_text = !is_text
	case is_text:
	case b == '[' || b == '{':
		depth += 1
		if depth > DEPTH_MAX do return false
	case b == ']' || b == '}': depth -= 1
	}
	return true
}
