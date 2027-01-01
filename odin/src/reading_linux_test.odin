#+build linux
package ice

import "core:bufio"
import "core:fmt"
import "core:io"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"

// Ice's side of `tests/reading_linux.sh`: the script is the reader and every other program, and says here line by line what the
// reader would click. Without the script, this does nothing.
@(test)
the_script_for_linux_gets_what_it_asks_for :: proc(t: ^testing.T) {
	folder := os.get_env("ICE_READING_SCRIPT", context.allocator)
	defer delete(folder)
	if folder == "" do return
	State :: struct { mutex: sync.Mutex, answers: ^os.File, flows: u64 }
	s: State
	answers, err := os.open(strings.concatenate({folder, "/answers"}, context.temp_allocator), {.Write})
	if !testing.expect(t, err == nil) do return
	s.answers = answers
	defer os.close(answers)
	tell :: proc(s: ^State, format: string, args: ..any) {
		sync.guard(&s.mutex)
		_, _ = os.write_string(s.answers, fmt.tprintfln(format, ..args))
	}
	asks :: proc(data: rawptr, asked: Proxy_Asked) -> Proxy_Answer {
		s := cast(^State)data
		return {flow = sync.atomic_add(&s.flows, 1) + 1, program = new_clone(Program{path = strings.clone("/usr/bin/curl")})}
	}
	hears :: proc(data: rawptr, event: Event) {
		event := event
		s := cast(^State)data
		#partial switch e in event {
		case Flow_Unread: tell(s, "unread %s", e.why)
		case Flow_Said: if e.chunk.is_decrypted && !e.chunk.is_outbound do tell(s, "read %d", len(e.chunk.bytes))
		case Flow_Closed: tell(s, "closed")
		}
		event_free(event)
	}

	authority, ok, problem := authority_load(folder)
	defer authority_free(&authority)
	if !testing.expect_value(t, problem, "") do return
	if !ok {
		authority, problem = authority_make()
		testing.expect_value(t, authority_save(folder, authority), "")
	}
	policy := reading_default()
	policy.is_on, policy.sites = true, {"shop.example"}
	// Without an anchor: the system says whom to believe.
	relay: ^Relay
	relay, problem = relay_open(authority)
	if !testing.expect_value(t, problem, "") do return
	defer relay_close(relay)
	proxy: ^Proxy
	proxy, problem = proxy_open(relay, policy, &s, asks, hears)
	if !testing.expect_value(t, problem, "") do return
	defer proxy_close(proxy)
	tell(&s, "port %d", proxy.port)

	input: bufio.Scanner
	bufio.scanner_init(&input, io.to_reader(os.to_stream(os.stdin)))
	defer bufio.scanner_destroy(&input)
	for bufio.scanner_scan(&input) {
		switch bufio.scanner_text(&input) {
		case "trust": tell(&s, "trust %s.", authority_trust(authority))
		case "untrust": tell(&s, "untrust %s.", authority_untrust(authority))
		case "trusted": tell(&s, "trusted %v", authority_is_trusted(authority))
		case "certificate": // for OpenSSL to look at
			signer: Authority_Signer
			signer, ok = authority_signer(authority)
			der := authority_leaf(&signer, "shop.example", now_moment(), context.temp_allocator)
			authority_signer_clear(&signer)
			for pair in ([2][2]string{{"/ice.pem", authority_pem(authority.certificate, context.temp_allocator)}, {"/leaf.pem", authority_pem(der, context.temp_allocator)}}) {
				testing.expect(t, os.write_entire_file(strings.concatenate({folder, pair[0]}, context.temp_allocator), transmute([]u8)pair[1]) == nil)
			}
			tell(&s, "certificate")
		case "forget": authority_forget(folder); tell(&s, "forgotten")
		}
		free_all(context.temp_allocator)
	}
}
