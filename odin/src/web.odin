package ice

import "core:fmt"
import "core:strings"
import "core:time"

// Lists of sites come from the web, and only when the reader asks for one. Whoever hands them out sees that somebody did, and
// nothing about who or what for.

// Not on the main thread. Both belong to the caller. `problem`: in words, "" when it worked.
web_fetch :: proc(url: string, bytes_max: int) -> (bytes: []u8, problem: string) {
	place := curl_path()
	if place == "" do return nil, strings.clone("That needs curl, and it isn’t on " + THIS_COMPUTER + ".")
	// Lists move from one address to another now and then, so it may be sent on, but never to a page that isn't encrypted.
	command := [?]string{
		place, "-q", "-fsSL", "--proto", "=https", "--tlsv1.2", "--max-redirs", "4", "--max-time", "60", "--max-filesize", fmt.tprint(bytes_max),
		"-A", "Ice", "-H", "Accept-Language: *", "--", url,
	}
	out, code := program_output(command[:], 65 * time.Second, bytes_max + 1)
	switch {
	case code == 63 || len(out) > bytes_max: problem = "It is too long."
	case code != 0: problem = "The server isn’t available right now."
	case len(out) == 0: problem = "There is nothing in it."
	case: return out[:], ""
	}
	delete(out)
	return nil, strings.clone(problem)
}
