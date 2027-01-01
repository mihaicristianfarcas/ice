package ice

import "core:time"

// A program without a bundle of its own can't tell macOS anything, so Apple's Script Editor does it for Ice. That is also
// the name the notification has in the settings of the system.

@(private = "file")
SCRIPT :: `on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run`

notice_show :: proc(title, body: string) { program_output({"/usr/bin/osascript", "-e", SCRIPT, "--", title, body}, 10 * time.Second, 4096) }
