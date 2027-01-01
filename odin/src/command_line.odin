package ice

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:unicode/utf8"
@(require) import win "core:sys/windows"

// Asks Ice's record questions: for people in a terminal, for scripts, and for agents, which can also speak to it through
// `ice serve`. It only reads, so it can run while Ice does, and no command here changes anything.

CLI_NAME :: "ice-cli" when ODIN_OS == .Windows else "ice"
PROGRAM_IS_KNOWN_BY :: "its name, bundle ID or path" when ODIN_OS == .Darwin else "its name or path"

Command_Option :: struct { name, value, meaning: string } // without a value it stands alone

Command :: struct {
	name:       string,
	words:      []string, // what may come without an option
	needed:     int, // and how many of them have to
	summary:    string,
	options:    []Command_Option,
	run:        proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal),
	is_ready:   bool, // it answers no question itself, so it has no JSON
	is_without_record: bool,
}

@(private = "file")
SINCE_LONG :: Command_Option{"since", "TIME", "How far back: 15m, 24h, 7d or 2w. Or a moment: 2026-12-30T14:05. Usually 24h."}
@(private = "file")
UNTIL :: Command_Option{"until", "TIME", "The end, if not now."}
@(private = "file")
APP :: Command_Option{"app", "NAME", "Only this program: " + PROGRAM_IS_KNOWN_BY + "."}
@(private = "file")
SITE :: Command_Option{"site", "NAME", "Only what went to this site, such as github.com."}
@(private = "file")
SEARCH :: Command_Option{"search", "WORDS", "Words that all have to be in the names."}
@(private = "file")
SINCE :: Command_Option{"since", "TIME", "How far back: 15m, 24h or 7d. Usually 24h."}
@(private = "file")
CONTENTS :: Command_Option{"contents", "", "Also what was said on them, in the JSON. Bodies are Base64, and nothing is hidden."}

@(private = "file")
QUESTIONS := [?]Command {
	{name = "status", summary = "Whether Ice is running, how far back its record goes, and what there is to look at.", run = run_status},
	{
		name = "summary", summary = "Who talked to whom. One line per app, with --app one per site it went to, with --site one per app that went there.",
		options = {SINCE_LONG, UNTIL, APP, SITE, SEARCH, {"show", "WHAT", "all, to-look-at, new or blocked."}, {"order", "HOW", "total, sent or received."}, {"limit", "NUMBER", "How many lines at most. Usually 30."}},
		run = run_summary,
	},
	{
		name = "connections", summary = "Single connections, newest first. Ice keeps them for about a day.",
		options = {
			SINCE_LONG, UNTIL, APP, SITE, SEARCH, {"show", "WHAT", "all, to-look-at or blocked."}, {"order", "HOW", "newest, total, sent or received."},
			{"lookups", "", "Also list the name lookups (DNS)."}, {"limit", "NUMBER", "How many lines at most. Usually 30."},
		},
		run = run_connections,
	},
	{
		name = "connection", words = {"ID"}, needed = 1, summary = "One connection from start to finish. The ID is in the other answers.",
		options = {{"contents", "", "Also what was said on it, if Ice read along. Known kinds of secrets are hidden."}, {"request", "NUMBER", "With --contents: this request in full."}},
		run = run_connection,
	},
	{name = "who", words = {"ADDRESS"}, needed = 1, summary = "Who runs an IP address. Nobody is asked, the list is on " + THIS_COMPUTER + ".", run = run_who, is_without_record = true},
	{
		name = "serve", is_ready = true,
		summary = "Lets an AI agent ask the same questions, through the Model Context Protocol. The agent starts this itself:\n\n" +
			"  claude mcp add --scope user ice -- " + CLI_NAME + " serve\n  codex mcp add ice -- " + CLI_NAME + " serve\n\n" +
			"It can only read. What the agent reads goes to whoever runs its model.",
		options = {{"contents", "", "Lets it also read what was said on connections, if Ice read along. Known kinds of secrets are hidden."}},
		run = run_serve,
	},
}

@(private = "file")
RECORDS := [?]Command {
	{name = "flows", summary = "Raw connections that began in some time.", options = {SINCE, {"search", "WORDS", "Beginnings of words to look for."}, {"limit", "NUMBER", "How many lines at most. Usually 50."}, CONTENTS}, run = records_flows},
	{name = "top", summary = "Programs by how much they moved.", options = {SINCE, {"limit", "NUMBER", "How many lines at most. Usually 15."}}, run = records_top},
	{name = "alerts", summary = "Raw connections with a warning of any kind.", options = {SINCE, {"critical", "", "Only critical ones."}, {"limit", "NUMBER", "How many lines at most. Usually 50."}, CONTENTS}, run = records_alerts},
	{name = "rollups", summary = "Totals for each hour, app and place.", options = {{"days", "NUMBER", "How far back, up to 90. Usually 7."}, {"limit", "NUMBER", "How many lines at most. Usually 50."}}, run = records_rollups},
	{name = "snapshot", words = {"list"}, needed = 1, summary = "Which programs and places were known at some moment, to compare with later.", run = records_snapshots},
	{
		name = "diff", words = {"NAME"}, summary = "What is different since a snapshot, or in the last minutes compared to before.",
		options = {{"since", "TIME", "Compare from then on with what was before."}, {"baseline", "TIME", "How much before that. Usually 24h."}}, run = records_diff,
	},
	{name = "pins", summary = "Programs whose file is watched for changes.", run = records_pins},
	{name = "asn", words = {"ADDRESS"}, needed = 1, summary = "The raw entry behind who.", run = records_asn, is_without_record = true},
}

@(private = "file")
command_find :: proc(name: string) -> (c: Command, ok: bool) {
	name := name == "mcp" ? "serve" : name // as the Swift version calls it, which is in the settings of agents
	for one in QUESTIONS do if one.name == name do return one, true
	for one in RECORDS do if one.name == name do return one, true
	return
}

// Whether a program that also has a window was started to answer a question.
command_line_wants :: proc(arguments: []string) -> bool {
	if len(arguments) == 0 do return false
	_, is_command := command_find(arguments[0])
	return is_command || arguments[0] == "help" || arguments[0] == "pin" || arguments[0] == "unpin"
}

// ── What was typed ──

// Everything has to be understood: with a mistake that nobody mentions, the answer would be to another question than the one
// asked.
Command_Options :: struct {
	given: map[string]string, // without the dashes
	words: [dynamic]string,
}

command_options_read :: proc(arguments: []string, known: []Command_Option, words: []string, needed: int) -> (o: Command_Options, refusal: Refusal) {
	o.given.allocator, o.words.allocator = context.temp_allocator, context.temp_allocator
	are_options_over := false
	for i := 0; i < len(arguments); i += 1 {
		next := arguments[i]
		if !strings.has_prefix(next, "-") || next == "-" || are_options_over { append(&o.words, next); continue }
		if next == "--" { are_options_over = true; continue }
		name, _, value := strings.partition(strings.trim_left(next, "-"), "=")
		has_value := strings.contains_rune(next, '=')
		option: ^Command_Option
		if strings.has_prefix(next, "--") do for &k in known do if k.name == name do option = &k
		if option == nil {
			names := make([]string, len(known), context.temp_allocator)
			for k, j in known do names[j] = strings.concatenate({"--", k.name}, context.temp_allocator)
			slice.sort(names)
			there_are := len(names) == 0 ? "" : fmt.tprintf(" There are: %s.", strings.join(names, ", ", context.temp_allocator))
			return o, Unclear(fmt.tprintf("There is no option %s.%s", next, there_are))
		}
		if name in o.given do return o, Unclear(fmt.tprintf("--%s is there twice.", name))
		switch {
		case option.value == "":
			if has_value do return o, Unclear(fmt.tprintf("--%s takes no value.", name))
		case !has_value:
			// A value that looks like an option is a value that was forgotten.
			if i + 1 >= len(arguments) || strings.has_prefix(arguments[i + 1], "--") do return o, Unclear(fmt.tprintf("--%s needs a value.", name))
			i += 1
			value = arguments[i]
		}
		o.given[name] = value
	}
	if len(o.words) < needed do return o, Unclear(fmt.tprintf("%s is missing.", words[len(o.words)]))
	if len(o.words) > len(words) do return o, Unclear(fmt.tprintf("“%s” is too much. Put names with spaces between quotes.", o.words[len(words)]))
	return
}

command_whole :: proc(o: ^Command_Options, option: string, usual: int) -> (n: int, refusal: Refusal) {
	text, has := o.given[option]
	if !has do return usual, nil
	ok: bool
	n, ok = strconv.parse_int(text, 10)
	if !ok || n <= 0 do return 0, Unclear(fmt.tprintf("--%s has to be a whole number above 0, not “%s”.", option, text))
	return
}

command_moment :: proc(o: ^Command_Options, option, usual: string, now: Moment) -> (Moment, Refusal) {
	text, has := o.given[option]
	return inquiry_moment(has ? text : usual, now)
}

// to-look-at is how it is typed, to_look_at how it is written.
@(private = "file")
choice :: proc(o: ^Command_Options, option: string, words: [$E]string, all: []E) -> (chosen: E, refusal: Refusal) {
	text, has := o.given[option]
	if !has do return all[0], nil
	names := make([]string, len(all), context.temp_allocator)
	for one, i in all {
		names[i], _ = strings.replace_all(words[one], "_", "-", context.temp_allocator)
		if text == names[i] || text == words[one] do return one, nil
	}
	return all[0], Unclear(fmt.tprintf("--%s has to be one of: %s.", option, strings.join(names, ", ", context.temp_allocator)))
}

command_inquiry :: proc(o: ^Command_Options, show: []Inquiry_Show, order: []Flow_Order, now: Moment) -> (q: Inquiry, refusal: Refusal) {
	q.since = command_moment(o, "since", "24h", now) or_return
	if "until" in o.given do q.until = command_moment(o, "until", "", now) or_return
	q.app, q.site, q.search = o.given["app"], o.given["site"], o.given["search"]
	q.show = choice(o, "show", INQUIRY_SHOW, show) or_return
	q.order = choice(o, "order", INQUIRY_ORDER, order) or_return
	q.shows_lookups = "lookups" in o.given
	q.limit = command_whole(o, "limit", INQUIRY_LIMIT) or_return
	return
}

// ── The questions ──

@(private = "file")
told :: proc(o: ^Command_Options, a: Reply_To_Inquiry) -> string {
	return "json" in o.given ? strings.concatenate({json_page(inquiry_json(a)), "\n"}, context.temp_allocator) : inquiry_text(a)
}

@(private = "file")
run_status :: proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal) { return told(o, ask_status({path = record}) or_return), nil }

@(private = "file")
run_summary :: proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal) {
	q := command_inquiry(o, {.All, .To_Look_At, .New, .Blocked}, {.Total, .Sent, .Received}, now_moment()) or_return
	return told(o, ask_summary({path = record}, q) or_return), nil
}

@(private = "file")
run_connections :: proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal) {
	q := command_inquiry(o, {.All, .To_Look_At, .Blocked}, {.Newest, .Total, .Sent, .Received}, now_moment()) or_return
	return told(o, ask_connections({path = record}, q) or_return), nil
}

@(private = "file")
run_connection :: proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal) {
	request := 0
	if "request" in o.given {
		if "contents" not_in o.given do return "", Unclear("--request needs --contents.")
		request = command_whole(o, "request", 0) or_return
	}
	return told(o, ask_connection({path = record, shows_contents = "contents" in o.given}, o.words[0], request) or_return), nil
}

@(private = "file")
run_who :: proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal) { return told(o, ask_address(o.words[0]) or_return), nil }

@(private = "file")
run_serve :: proc(o: ^Command_Options, record: string) -> (text: string, refusal: Refusal) {
	// What is asked is let go of after each answer, and this has to outlive all of them.
	path := strings.clone(record)
	defer delete(path)
	agent_serve({path = path, shows_contents = "contents" in o.given})
	return
}

// ── Help ──

@(private = "file")
options_of :: proc(c: Command) -> []Command_Option {
	list := make([dynamic]Command_Option, context.temp_allocator)
	append(&list, ..c.options)
	if !c.is_ready do append(&list, Command_Option{"json", "", "Answer in JSON."})
	if !c.is_without_record do append(&list, Command_Option{"db", "FILE", "Another record than the one of " + THIS_COMPUTER + "’s Ice."})
	return list[:]
}

@(private = "file")
usage :: proc(c: Command) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, c.name)
	for word, i in c.words do fmt.sbprintf(&b, i < c.needed ? " %s" : " [%s]", word)
	return strings.to_string(b)
}

@(private = "file")
help_for :: proc(c: Command) -> string {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintfln(&b, "%s %s [options]\n\n%s\n", CLI_NAME, usage(c), c.summary)
	names := make([dynamic]string, context.temp_allocator)
	width := 0
	for o in options_of(c) {
		append(&names, o.value == "" ? fmt.tprintf("--%s", o.name) : fmt.tprintf("--%s %s", o.name, o.value))
		width = max(width, len(names[len(names) - 1]))
	}
	for o, i in options_of(c) do fmt.sbprintfln(&b, "  %s  %s", command_pad(names[i], width), o.meaning)
	return strings.to_string(b)
}

@(private = "file")
help_for_all :: proc() -> string {
	list :: proc(b: ^strings.Builder, commands: []Command) {
		for c in commands {
			first := c.summary
			if end := strings.index_any(first, ".:"); end >= 0 do first = first[:end]
			fmt.sbprintfln(b, "  %s %s", command_pad(usage(c), 33), first)
		}
	}
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintln(&b, "Asks what Ice recorded on " + THIS_COMPUTER + ".\n\nQuestions")
	list(&b, QUESTIONS[:])
	fmt.sbprintln(&b, "\nRecords")
	list(&b, RECORDS[:])
	fmt.sbprintln(&b, "\n" + CLI_NAME + " help COMMAND says more about one. They take --json, and none of them changes anything.")
	fmt.sbprintln(&b, "It ends with 1 when there is no answer, and with 2 when the question can’t be understood.")
	return strings.to_string(b)
}

// As wide as this, and no wider.
command_pad :: proc(s: string, width: int) -> string {
	n := utf8.rune_count_in_string(s)
	if n > width do return strings.cut(s, 0, width)
	return strings.concatenate({s, strings.repeat(" ", width - n, context.temp_allocator)}, context.temp_allocator)
}

// ── Running one ──

command_say :: proc(texts: ..string) -> bool {
	whole := transmute([]u8)strings.concatenate(texts, context.temp_allocator)
	for len(whole) > 0 {
		n, err := os.write(os.stdout, whole)
		if err != nil || n <= 0 do return false
		whole = whole[n:]
	}
	return true
}

// Where the window keeps the record. It asks SDL for the folder, which isn't started here for that.
command_record_path :: proc() -> string {
	from :: proc(variable, below: string) -> string {
		at := os.get_env(variable, context.temp_allocator)
		return at == "" ? "" : strings.concatenate({at, below}, context.temp_allocator)
	}
	folder: string
	when ODIN_OS == .Darwin do folder = from("HOME", "/Library/Application Support/Ice Odin/")
	else when ODIN_OS == .Windows do folder = from("APPDATA", `\Ice Odin\`)
	else {
		folder = from("XDG_DATA_HOME", "/Ice Odin/")
		if folder == "" do folder = from("HOME", "/.local/share/Ice Odin/")
	}
	return folder == "" ? "" : strings.concatenate({folder, RECORD_FILE}, context.temp_allocator)
}

// What `ice` says and how it ends: 0 with an answer, 1 without one, 2 when the question can't be understood.
command_line_answer :: proc(arguments: []string) -> (out, complaint: string, code: int) {
	rest := arguments
	wants_help := len(rest) == 0 || rest[0] == "help"
	for a in rest do wants_help |= a == "--help" || a == "-h"
	if len(rest) > 0 && rest[0] == "help" do rest = rest[1:]
	if len(rest) > 0 && rest[0] == "--version" do return VERSION + "\n", "", 0
	refuse :: proc(refusal: Refusal, command := "") -> (string, string, int) {
		text := visible(refusal_text(refusal), max(int), keeps_lines = true)
		if _, is_unclear := refusal.(Unclear); !is_unclear do return "", strings.concatenate({text, "\n"}, context.temp_allocator), 1
		return "", fmt.tprintf("%s\nTry: %s help%s%s\n", text, CLI_NAME, command == "" ? "" : " ", command), 2
	}
	name := ""
	for a in rest do if !strings.has_prefix(a, "-") { name = a; break }
	if name == "" {
		if !wants_help do return refuse(Unclear("What is the question?"))
		return help_for_all(), "", 0
	}
	if name == "pin" || name == "unpin" do return refuse(No_Answer("This only reads the record, so it can’t change which files are watched."))
	c, ok := command_find(name)
	if !ok do return refuse(Unclear(fmt.tprintf("There is no command “%s”.", name)))
	if wants_help do return help_for(c), "", 0
	if name == "snapshot" && len(rest) > 1 && (rest[1] == "save" || rest[1] == "delete") do return refuse(No_Answer("This only reads the record, so it can’t change the snapshots."))
	options, refusal := command_options_read(rest[1:], options_of(c), c.words, c.needed)
	if refusal != nil do return refuse(refusal, c.name)
	path := options.given["db"]
	if path == "" do path = command_record_path()
	out, refusal = c.run(&options, path)
	if refusal != nil do return refuse(refusal, c.name)
	return out, "", 0
}

// `ice status` and the others on the command line, and `ice serve` for an agent. The result is the exit code.
command_line_main :: proc(arguments: []string) -> int {
	when ODIN_OS == .Windows {
		// A console reads what is written to it in the code page of the country, unless it is told otherwise.
		win.SetConsoleOutputCP(.UTF8)
	}
	out, complaint, code := command_line_answer(arguments)
	if out != "" do command_say(out)
	if complaint != "" do fmt.eprint(complaint)
	return code
}
