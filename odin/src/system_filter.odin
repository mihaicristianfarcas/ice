package ice

// What a system has to provide so that Ice can watch connections there, and hold them back. The core (filter.odin) decides,
// the host (filter_host.odin) runs one thread for it, and this is all that is between them and the system.
//
// Everything happens on the filter's own thread except `wakes`. The system calls these of the core, for each connection:
//
//   filter_open      before its first packet leaves or arrives, with an id from `flow_id_new`. The verdict says what to do
//   filter_sent      what the app says first, while the verdicts ask for it. `offset` counts from the start
//   filter_received  what comes back from a name server
//   filter_heard     an answer of a name server on this computer
//   filter_moved     how much has moved in all, whenever it knows. More often while `host.is_watched`
//   filter_closed    once it is over
//
// A system that can't hold anything (`Block` isn't in what `opens` gives back) ignores the verdicts, or hands the events of
// its own monitor to `host_tell` and never calls the core.
System_Filter :: struct {
	// Begins. `problem` is in words for the reader when something doesn't work; what does work still runs.
	opens:   proc(h: ^Filter_Host) -> (can: Abilities, problem: string),
	// Hands over what has happened since. When that is nothing it waits, for `seconds` at most, below 0: until `wakes`.
	waits:   proc(h: ^Filter_Host, seconds: f64),
	wakes:   proc(h: ^Filter_Host), // ends `waits`, also one that hasn't begun yet. From any thread
	// Other rules, another relay, or somebody looks now: `filter_acts(h.filter.rules)`, `h.relay`, `h.is_watched`.
	changes: proc(h: ^Filter_Host) -> (problem: string),
	resumes: proc(h: ^Filter_Host, id: u64, verdict: Open_Verdict, is_read: bool), // a paused one goes on
	lets_go: proc(h: ^Filter_Host, id: u64), // of first bytes that were held
	cuts:    proc(h: ^Filter_Host, id: u64), // ends an open one at once, for both sides
	closes:  proc(h: ^Filter_Host), // takes away everything `opens` and `changes` made. Traffic goes on
}

// The one of this system is `system_filter()`, in system_filter_linux.odin, system_filter_windows.odin and system_filter_watch.odin.
