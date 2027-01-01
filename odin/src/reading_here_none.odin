#+build !windows
package ice

// Where the service reads along, the window has nothing to do for it (reading_here_windows.odin).

READS_HERE :: false

reading_here_is_on :: proc() -> bool { return false }
reading_here_begin :: proc(folder: string, wake_kind: u32) {}
reading_here_use :: proc(e: ^Explorer) {}
reading_here_take :: proc(e: ^Explorer) {}
reading_here_answer :: proc(flow: u64, allows: bool) -> bool { return false }
reading_here_hides :: proc(event: Event) -> bool { return false }
reading_here_end :: proc() {}
reading_here_free :: proc() {}
