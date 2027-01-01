package ice

import "core:time"

// Every desktop that shows notifications answers to this program, which comes with it.
notice_show :: proc(title, body: string) {
	program_output({"notify-send", "--app-name=Ice", "--icon=network-workgroup", "--", title, body}, 10 * time.Second, 4096)
}
