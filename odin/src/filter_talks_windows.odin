package ice

import "core:fmt"
import "core:os"

// Only for tests/filter_windows.ps1, which has no other way to look inside a service.
@(private = "file")
TALKS :: #config(ICE_TALKS, false)

filter_talks :: proc(words: ..any) {
	if !TALKS do return
	file, err := os.open(`C:\Windows\Temp\ice-talks.txt`, {.Write, .Create, .Append})
	if err != nil do return
	defer os.close(file)
	fmt.fprintln(file, args = words)
}
