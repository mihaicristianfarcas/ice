#+build darwin
package ice

// macOS only lets a system extension with Apple's permission hold connections. Until that is here, the service watches with
// administrator's eyes: it sees the programs of every user, the names, the amounts, and it can record packets. It says so by
// leaving `Block` out of what it can do.

import "core:sync"
import "core:time"

@(private = "file")
Watching :: struct { monitor: ^Monitor, wakes: sync.Sema }

system_filter :: proc() -> System_Filter {
	return {
		opens = proc(h: ^Filter_Host) -> (can: Abilities, problem: string) {
			w := new(Watching)
			h.state = w
			w.monitor = monitor_start(0, 0, gives = watching_gives, gives_to = h)
			return {.Capture, .Names, .Amounts}, ""
		},
		waits = proc(h: ^Filter_Host, seconds: f64) {
			w := cast(^Watching)h.state
			if seconds < 0 do sync.sema_wait(&w.wakes)
			else do sync.sema_wait_with_timeout(&w.wakes, time.Duration(seconds * 1e9))
		},
		// The thread can still be on its way to `opens`. Then it reads its mail right after it.
		wakes = proc(h: ^Filter_Host) { if w := cast(^Watching)sync.atomic_load(&h.state); w != nil do sync.sema_post(&w.wakes) },
		changes = proc(h: ^Filter_Host) -> string { monitor_watched((cast(^Watching)h.state).monitor, h.is_watched); return "" },
		resumes = proc(h: ^Filter_Host, id: u64, verdict: Open_Verdict, is_read: bool) {},
		lets_go = proc(h: ^Filter_Host, id: u64) {},
		cuts = proc(h: ^Filter_Host, id: u64) {},
		closes = proc(h: ^Filter_Host) {
			w := cast(^Watching)h.state
			monitor_stop(w.monitor)
			free(w)
		},
	}
}

@(private = "file")
watching_gives :: proc(data: rawptr, events: []Event) {
	for event in events do #partial switch e in event {
	// Neither can travel: a picture is drawn by the window, and what the service sees is in what it says it can do.
	case Icon_Found: event_free(event)
	case Sees:
	case: host_tell(cast(^Filter_Host)data, event)
	}
}
