package filter_client

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import ice "../../src"

// Plays the window for tests/filter_linux.sh: takes orders from its input, one in each line, and writes down what the
// service says.
//
//   mode watch|ask|rules|lockdown
//   rule block|allow [name=…] [site=…] [path=…] [address=…] [port=…] [direction=in|out]      adds one, and sends all
//   clear                       no rules
//   answer yes|no|never         what to say to every question from here on
//   read site=…,…               reads along with these sites
//   http3                       only looks for names in the greetings of HTTP/3
//   unread                      neither
//   authority FILE              makes one, and writes its certificate there, as DER
//   drop                        lets go of the line, and comes back
//   say TEXT                    writes the text down, once everything before it was sent

mutex: sync.Mutex
rules: [dynamic]ice.Rule
mode: ice.Firewall_Mode
answers := "never"
link: ^ice.Link
path, user: string

main :: proc() {
	if len(os.args) != 3 { fmt.eprintln("filter_client LINE USER"); os.exit(2) }
	path, user = os.args[1], os.args[2]
	link = ice.link_open(0, path, user)
	thread.create_and_start(listen)
	text: [4096]u8
	rest := ""
	for {
		n, err := os.read(os.stdin, text[:])
		if err != nil || n <= 0 do break
		rest = strings.concatenate({rest, string(text[:n])})
		for {
			at := strings.index_byte(rest, '\n')
			if at < 0 do break
			sync.guard(&mutex)
			obey(rest[:at])
			rest = rest[at + 1:]
		}
	}
	ice.link_close(link)
	os.exit(0)
}

obey :: proc(row: string) {
	words := strings.fields(row)
	if len(words) == 0 do return
	word := len(words) > 1 ? words[1] : ""
	switch words[0] {
	case "mode":
		switch word {
		case "watch": mode = .Watch
		case "ask": mode = .Ask
		case "rules": mode = .Rules
		case "lockdown": mode = .Lockdown
		}
		send_rules()
	case "rule":
		r := ice.Rule{id = u64(len(rules) + 1), is_on = true, action = word == "allow" ? .Allow : .Block, name = "Test"}
		for w in words[2:] {
			name, _, value := strings.partition(w, "=")
			switch name {
			case "name": r.name = value
			case "site": r.site = value
			case "path": r.path = value
			case "address": r.address = value
			case "port": n, _ := strconv.parse_int(value); r.port = u16(n)
			case "direction": r.direction = value == "in" ? .In : .Out
			}
		}
		append(&rules, r)
		send_rules()
	case "clear":
		clear(&rules)
		send_rules()
	case "answer": answers = word
	case "unread": ice.link_send(link, ice.Set_Reading{})
	case "read": ice.link_send(link, ice.Set_Reading{{is_on = true, sites = strings.split(strings.trim_prefix(word, "site="), ","), reads_plain = true, bytes_max = 65_536}})
	case "http3": ice.link_send(link, ice.Set_Reading{{names_in_http3 = true}})
	case "authority":
		authority, _ := ice.authority_make()
		if err := os.write_entire_file(word, authority.certificate); err != nil do say(fmt.tprint("could not write", word, err))
		ice.link_send(link, ice.Set_Authority{authority.certificate, authority.key})
	case "drop":
		ice.link_close(link)
		link = ice.link_open(0, path, user)
	case "say": say(row[4:])
	}
}

send_rules :: proc() { ice.link_send(link, ice.Set_Firewall{{mode = mode, rules = rules[:]}}) }

say :: proc(text: string) { os.write_string(os.stdout, strings.concatenate({text, "\n"}, context.temp_allocator)) }

listen :: proc() {
	for {
		{
			sync.guard(&mutex)
			for reply in ice.link_take(link) {
				reply := reply
				#partial switch r in reply {
				case ice.Welcome:
					say(fmt.tprint("welcome", r.can))
					send_rules()
				case ice.Service_Status: say(fmt.tprintf("status %v filtering=%v reading=%v open=%d blocked=%d problem=%q", r.mode, r.is_filtering, r.is_reading, r.open, r.blocked, r.problem))
				case ice.Ask:
					say(fmt.tprintf("ask %d %s %s:%d host=%s", r.flow, r.program.path, ice.address_text(r.remote), r.port, r.host))
					if answers != "never" do ice.link_send(link, ice.Give_Answer{r.flow, answers == "yes", false})
				case ice.Ask_Is_Over: say(fmt.tprintf("over %d", r.flow))
				case ice.Batch:
					for event in r.events do tell(event)
					ice.link_send(link, ice.Got_Batch{r.number})
				}
				ice.wire_free(&reply)
			}
		}
		free_all(context.temp_allocator)
		time.sleep(5 * time.Millisecond) // the window is woken by SDL, which isn't here
	}
}

tell :: proc(event: ice.Event) {
	#partial switch e in event {
	case ^ice.Flow:
		say(fmt.tprintf("flow %d %v %v %s:%d host=%s program=%s pid=%d %s%s%sout=%d in=%d by=%s on=%s", e.id, e.state, e.transport, ice.address_text(e.remote), e.remote_port, e.host,
			e.program != nil ? e.program.path : "", e.program != nil ? e.program.pid : 0, e.is_inbound ? "inbound " : "", e.was_open ? "was_open " : "", e.is_switched ? "switched " : "", e.out, e.inn, e.blocked_by, e.network))
	case ice.Flow_Moved: say(fmt.tprintf("moved %d out=%d in=%d", e.id, e.out, e.inn))
	case ice.Flow_Closed: say(fmt.tprintf("closed %d", e.id))
	case ice.Flow_Blocked: say(fmt.tprintf("blocked %d by=%s", e.id, e.by))
	case ice.Flow_Named: say(fmt.tprintf("named %d host=%s", e.id, e.host))
	case ice.Flow_Greeted: say(fmt.tprintf("greeted %d host=%s", e.id, e.hello != nil ? e.hello.name : ""))
	case ice.Flow_Asked: say(fmt.tprintf("asked %d name=%s", e.id, e.question != nil ? e.question.name : ""))
	case ice.Flow_Unread: say(fmt.tprintf("unread %d %s", e.id, e.why))
	case ice.Flow_Read: say(fmt.tprintf("read %d %s %s%s status=%d decrypted=%v", e.id, e.exchange.method, e.exchange.host, e.exchange.path, e.exchange.status, e.exchange.is_decrypted))
	}
}
