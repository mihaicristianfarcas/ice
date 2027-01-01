#+build darwin, linux
package ice

import "core:os"
import "core:strings"

// Opens Ice when the reader logs in: one small file that says so, which the reader can see and delete.

@(private = "file")
login_path :: proc() -> string {
	home := os.get_env("HOME", context.temp_allocator)
	if home == "" do return ""
	when ODIN_OS == .Darwin {
		return strings.concatenate({home, "/Library/LaunchAgents/ice.odin.plist"}, context.temp_allocator)
	} else {
		config := os.get_env("XDG_CONFIG_HOME", context.temp_allocator)
		if config == "" do config = strings.concatenate({home, "/.config"}, context.temp_allocator)
		return strings.concatenate({config, "/autostart/ice-odin.desktop"}, context.temp_allocator)
	}
}

login_is_on :: proc() -> bool { path := login_path(); return path != "" && os.exists(path) }

login_set :: proc(is_on: bool) -> (problem: string) {
	path := login_path()
	if path == "" do return "Ice doesn’t know where your home folder is."
	if !is_on {
		if os.exists(path) && os.remove(path) != nil do return "Ice couldn’t be taken off the list of what opens when you log in."
		return ""
	}
	program, err := os.get_executable_path(context.temp_allocator)
	if err != nil do return "Ice couldn’t be set to open when you log in."
	when ODIN_OS == .Darwin {
		name := program
		for pair in ([?][2]string{{"&", "&amp;"}, {"<", "&lt;"}, {">", "&gt;"}}) do name, _ = strings.replace_all(name, pair[0], pair[1], context.temp_allocator)
		text := strings.concatenate({`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>ice.odin</string>
<key>ProgramArguments</key><array><string>`, name, `</string><string>--background</string></array>
<key>RunAtLoad</key><true/>
<key>ProcessType</key><string>Interactive</string>
</dict></plist>
`}, context.temp_allocator)
	} else {
		// In a desktop entry a path in quotes needs these four escaped, and a percent sign twice.
		name := program
		for pair in ([?][2]string{{`\`, `\\\\`}, {`"`, `\\"`}, {"`", "\\\\`"}, {"$", `\\$`}, {"%", "%%"}}) do name, _ = strings.replace_all(name, pair[0], pair[1], context.temp_allocator)
		text := strings.concatenate({"[Desktop Entry]\nType=Application\nName=Ice\nExec=\"", name, "\" --background\nTerminal=false\n"}, context.temp_allocator)
	}
	folder := path[:strings.last_index_byte(path, '/')]
	if !os.exists(folder) do _ = os.make_directory_all(folder)
	if os.write_entire_file(path, transmute([]u8)text) != nil do return "Ice couldn’t be set to open when you log in."
	return ""
}
