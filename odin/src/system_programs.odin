#+build linux, windows
package ice

import "core:os"
import "core:time"

// Starts a program and waits for what it prints, for at most `longest`. `code` is -1 when it didn't end by itself in time.
// The caller frees `out`. macOS has its own way, in system_darwin.odin.
program_output :: proc(command: []string, longest: time.Duration, bytes_max: int) -> (out: [dynamic]u8, code: int) {
	code = -1
	reads, writes, err := os.pipe()
	if err != nil do return
	defer os.close(reads)
	p, failed := os.process_start({command = command, stdout = writes})
	os.close(writes)
	if failed != nil do return
	started := time.tick_now()
	is_whole := false
	for len(out) < bytes_max {
		if time.tick_since(started) > longest do break
		has_data, pipe_err := os.pipe_has_data(reads)
		if pipe_err == .Broken_Pipe || pipe_err == .EOF { is_whole = true; break }
		if pipe_err != nil do break
		if !has_data {
			// A pipe can't be waited for with a limit on Windows, so it is asked again. That goes on for as long as the program runs.
			time.sleep(5 * time.Millisecond)
			continue
		}
		piece: [16 * 1024]u8 = ---
		n, read_err := os.read(reads, piece[:])
		append(&out, ..piece[:max(0, n)])
		if read_err != nil || n <= 0 { is_whole = read_err == .EOF || read_err == .Broken_Pipe || n == 0; break }
	}
	if !is_whole do _ = os.process_kill(p)
	// Waiting also closes what the system keeps about it.
	state, wait_err := os.process_wait(p, is_whole ? 5 * time.Second : time.Second)
	if wait_err == nil && is_whole && state.exited do code = state.exit_code
	return
}

