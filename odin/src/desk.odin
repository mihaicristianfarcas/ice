package ice

import "base:runtime"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import sdl "vendor:sdl3"

// Where Ice is while its window is closed: a mark in the menu bar or the tray, with the first few lines of the window one
// click away. And the system's own dialogs for files.

TRAY_LINES :: 5
TRAY_EVERY :: 5 // seconds. The words in the menu are only made anew when they differ, but nobody tells Ice when it opens

Tray_Entry :: enum u8 { Summary, Line_1, Line_2, Line_3, Line_4, Line_5, Mode, Pause, Newer, Open, Packets, Settings, Feedback, Quit }

Tray :: struct {
	tray:     ^sdl.Tray,
	entries:  [Tray_Entry]^sdl.TrayEntry,
	modes:    [Firewall_Mode]^sdl.TrayEntry,
	labels:   [Tray_Entry]string, // owned
	tooltip:  string, // owned
	is_noteworthy: bool,
	has_icon: bool,
	at:       f64, // when it was last looked at, on the frame's clock
	lines:    [TRAY_LINES]Tray_Line,
	bytes:    u64, // everything that moved, when the rate was last worked out
	bytes_at: Moment,
	acts:     Maybe(int), // what was chosen: a `Tray_Entry`, or 100 and a mode
}

Tray_Line :: struct { is_flow: bool, flow: u64, scope: Scope_Kind, id, title: string } // the texts are owned

@(private = "file")
tray_chosen :: proc "c" (data: rawptr, _: ^sdl.TrayEntry) {
	context = app.ctx
	app.tray.acts = int(uintptr(data))
	event := sdl.Event{type = sdl.EventType(app.wake_kind)}
	_ = sdl.PushEvent(&event)
}

// False where the desktop has no place for it. Then closing the window ends Ice.
tray_open :: proc(t: ^Tray) -> bool {
	t.tray = sdl.CreateTray(nil, "Ice")
	if t.tray == nil do return false
	menu := sdl.CreateTrayMenu(t.tray)
	if menu == nil { sdl.DestroyTray(t.tray); t.tray = nil; return false }
	add :: proc(menu: ^sdl.TrayMenu, label: cstring, act: int, flags := sdl.TRAYENTRY_BUTTON) -> ^sdl.TrayEntry {
		entry := sdl.InsertTrayEntryAt(menu, -1, label, flags)
		if entry != nil && flags != sdl.TRAYENTRY_SUBMENU do sdl.SetTrayEntryCallback(entry, tray_chosen, rawptr(uintptr(act)))
		return entry
	}
	t.entries[.Summary] = add(menu, "Ice", int(Tray_Entry.Summary))
	for i in 0 ..< TRAY_LINES do t.entries[Tray_Entry(int(Tray_Entry.Line_1) + i)] = add(menu, " ", int(Tray_Entry.Line_1) + i)
	_ = sdl.InsertTrayEntryAt(menu, -1, nil, {})
	t.entries[.Mode] = add(menu, "Mode", 0, sdl.TRAYENTRY_SUBMENU)
	if t.entries[.Mode] != nil {
		modes := sdl.CreateTraySubmenu(t.entries[.Mode])
		for mode in Firewall_Mode do t.modes[mode] = add(modes, strings.clone_to_cstring(MODE_WORDS[mode], context.temp_allocator), 100 + int(mode), sdl.TRAYENTRY_CHECKBOX)
	}
	t.entries[.Pause] = add(menu, "Pause", int(Tray_Entry.Pause))
	t.entries[.Newer] = add(menu, "Check for updates", int(Tray_Entry.Newer))
	_ = sdl.InsertTrayEntryAt(menu, -1, nil, {})
	t.entries[.Open] = add(menu, "Open Ice", int(Tray_Entry.Open))
	t.entries[.Packets] = add(menu, "Packets", int(Tray_Entry.Packets))
	t.entries[.Settings] = add(menu, "Settings", int(Tray_Entry.Settings))
	t.entries[.Feedback] = add(menu, "Send feedback", int(Tray_Entry.Feedback))
	t.entries[.Quit] = add(menu, "Quit", int(Tray_Entry.Quit))
	return true
}

tray_close :: proc(t: ^Tray) {
	if t.tray != nil do sdl.DestroyTray(t.tray)
	for l in t.labels do delete(l)
	for l in t.lines { delete(l.id); delete(l.title) }
	delete(t.tooltip)
	t^ = {}
}

@(private = "file")
tray_label :: proc(t: ^Tray, which: Tray_Entry, text: string) {
	if t.entries[which] == nil || t.labels[which] == text do return
	text_set(&t.labels[which], text)
	sdl.SetTrayEntryLabel(t.entries[which], strings.clone_to_cstring(text, context.temp_allocator))
}

// What the menu says. Called when events came in, so nothing happens on a quiet computer.
tray_update :: proc(e: ^Explorer) {
	t := &app.tray
	if t.tray == nil || ui.now - t.at < TRAY_EVERY && t.has_icon do return
	t.at = ui.now
	now := explorer_now(e)
	board := board_make(e.store, {span = .Now, now = now})
	defer board_free(board)

	summary := e.store.is_paused ? "Paused" : fmt.tprintf("%s online", words_count(board.total, "app"))
	if board.flagged > 0 do summary = fmt.tprintf("%s, %d to look at", summary, board.flagged)
	tray_label(t, .Summary, summary)
	for i in 0 ..< TRAY_LINES {
		which := Tray_Entry(int(Tray_Entry.Line_1) + i)
		line := &t.lines[i]
		delete(line.id); delete(line.title)
		line^ = {}
		is_there := i < len(board.lines)
		sdl.SetTrayEntryEnabled(t.entries[which], is_there)
		if !is_there { tray_label(t, which, " "); continue }
		l := &board.lines[i]
		reason := ""
		if flag, has := l.flag.?; has do reason = fmt.tprintf(" (%s)", words_reason(flag))
		tray_label(t, which, fmt.tprintf("%s, %s%s", l.app.name, words_bytes(l.bytes), reason))
		line.title = strings.clone(l.app.name)
		switch to in l.opens {
		case Scope: line.scope, line.id = to.kind, strings.clone(to.id)
		case u64: line.is_flow, line.flow = true, to
		}
	}
	for mode in Firewall_Mode do if t.modes[mode] != nil do sdl.SetTrayEntryChecked(t.modes[mode], e.control.prefs.firewall.mode == mode)
	if t.entries[.Mode] != nil do sdl.SetTrayEntryEnabled(t.entries[.Mode], can(e.control, .Block))
	tray_label(t, .Pause, e.store.is_paused ? "Resume" : "Pause")
	newer := e.control.update.release.version
	tray_label(t, .Newer, newer != "" ? fmt.tprintf("Ice %s is available", newer) : "Check for updates")

	moved := e.store.moved_out + e.store.moved_in
	rate := t.bytes_at > 0 && now > t.bytes_at && moved > t.bytes ? f64(moved - t.bytes) / (now - t.bytes_at) : 0
	t.bytes, t.bytes_at = moved, now
	tooltip := fmt.tprintf("Ice, %s\n%s a second", summary, words_bytes(u64(rate)))
	if tooltip != t.tooltip {
		text_set(&t.tooltip, tooltip)
		sdl.SetTrayTooltip(t.tray, strings.clone_to_cstring(tooltip, context.temp_allocator))
	}
	// A line that goes through ice. When there is something to look at, the ice becomes an exclamation mark.
	if noteworthy := board.flagged > 0; !t.has_icon || noteworthy != t.is_noteworthy {
		t.has_icon, t.is_noteworthy = true, noteworthy
		pixels := tray_pixels(noteworthy)
		if surface := sdl.CreateSurfaceFrom(TRAY_SIZE, TRAY_SIZE, .RGBA32, raw_data(pixels), TRAY_SIZE * 4); surface != nil {
			sdl.SetTrayIcon(t.tray, surface)
			sdl.DestroySurface(surface)
		}
	}
}

TRAY_SIZE :: 44

@(private = "file")
tray_pixels :: proc(noteworthy: bool) -> []u8 {
	calm := [][][2]f32{
		{{9, 2}, {16.5, 2}, {12.5, 10}, {6.5, 7}}, {{9, 17}, {1.5, 17}, {5.5, 9}, {11.5, 12}},
		{{0, 7}, {6.5, 7}, {5.5, 9}, {0, 9}}, {{18, 12}, {11.5, 12}, {12.5, 10}, {18, 10}},
	}
	note := [][][2]f32{{{5.25, 11}, {9.75, 2}, {15.75, 2}, {11.25, 11}}, {{4.25, 13}, {10.25, 13}, {8.25, 17}, {2.25, 17}}}
	// Bars are dark or light by themselves. This follows the system, as near as it says.
	shade: u8 = sdl.GetSystemTheme() == .LIGHT ? 0x15 : 0xee
	return shape_pixels(noteworthy ? note : calm, TRAY_SIZE, shade)
}

// What was chosen in it. True when Ice should end.
tray_act :: proc(e: ^Explorer) {
	t := &app.tray
	act, has := t.acts.?
	if !has do return
	t.acts = nil
	if act >= 100 { set_mode(e, Firewall_Mode(clamp(act - 100, 0, len(Firewall_Mode) - 1))); t.at = 0; return }
	switch which := Tray_Entry(act); which {
	case .Summary: window_show(); if app.tray.is_noteworthy do go_home(e, .To_Look_At)
	case .Line_1, .Line_2, .Line_3, .Line_4, .Line_5:
		line := t.lines[act - int(Tray_Entry.Line_1)]
		if line.title == "" do return
		window_show()
		e.screen, e.control.setup.is_shown = .Explorer, false
		if line.is_flow do flow_open(e, line.flow, .None)
		else do enter(e, {line.scope, line.id}, line.title, app_named(e.store, line.id, line.title))
	case .Mode:
	case .Pause: pause(e, !e.store.is_paused); t.at = 0
	case .Newer: window_show(); settings_show(e, .General); if e.control.update.release.version == "" do update_check(e)
	case .Open: window_show()
	case .Packets: window_show(); packets_show(e)
	case .Settings: window_show(); settings_show(e, e.settings.tab)
	case .Feedback: feedback_open(e)
	case .Quit: quit()
	}
}

@(private = "file")
app_named :: proc(s: ^Store, id, title: string) -> App_Party {
	for _, p in s.programs do if a := app_of(p); a.id == id do return a
	return {id = id, name = title, is_system = id == SYSTEM_ID}
}

// ── Files ──

File_Use :: enum u8 { None, List, Capture_Open, Capture_Save, Save }

@(private = "file")
Files :: struct {
	mutex: sync.Mutex,
	use:   File_Use,
	path:  string, // owned, what was chosen
	bytes: []u8, // owned, what waits for a place
	is_open: bool, // one dialog at a time
}

@(private = "file")
files: Files

// The system may call this from any thread.
@(private = "file")
file_chosen :: proc "c" (_: rawptr, list: [^]cstring, _: i32) {
	context = runtime.default_context()
	{
		sync.guard(&files.mutex)
		delete(files.path)
		files.path = list != nil && list[0] != nil ? strings.clone(string(list[0])) : ""
	}
	event := sdl.Event{type = sdl.EventType(app.wake_kind)}
	_ = sdl.PushEvent(&event)
	sync.atomic_store(&files.is_open, false)
}

file_open :: proc(use: File_Use) {
	if app.window == nil || sync.atomic_load(&files.is_open) do return
	files.use, files.is_open = use, true
	sdl.ShowOpenFileDialog(file_chosen, nil, app.window, nil, 0, nil, false)
}

// Asks where, and writes `bytes` there. Takes a copy.
file_save :: proc(name: string, bytes: []u8) {
	if app.window == nil || sync.atomic_load(&files.is_open) do return
	delete(files.bytes)
	files.bytes = make([]u8, len(bytes))
	copy(files.bytes, bytes)
	files.use, files.is_open = .Save, true
	sdl.ShowSaveFileDialog(file_chosen, nil, app.window, nil, 0, strings.clone_to_cstring(name, context.temp_allocator))
}

// Asks only where. What goes there is worked out afterwards.
file_ask :: proc(use: File_Use, name: string) {
	if app.window == nil || sync.atomic_load(&files.is_open) do return
	files.use, files.is_open = use, true
	sdl.ShowSaveFileDialog(file_chosen, nil, app.window, nil, 0, strings.clone_to_cstring(name, context.temp_allocator))
}

// What the reader chose in a dialog, if they did.
files_take :: proc(e: ^Explorer) {
	path: string
	{
		sync.guard(&files.mutex)
		path, files.path = files.path, ""
	}
	if path == "" do return
	defer delete(path)
	use := files.use
	files.use = .None
	switch use {
	case .None:
	case .List: list_take_file(e, path)
	case .Capture_Open: packets_show(e); if is_capturing(e) do recording_stop(e); packets_open_file(packets_of(e), path)
	case .Capture_Save: packets_save_file(packets_of(e), path, e.packets.saves_visible)
	case .Save:
		// What somebody saves may hold what was said, so only they can read it.
		err := os.write_entire_file(path, files.bytes, PRIVATE)
		say(e, err == nil ? fmt.tprintf("Saved as %s.", file_name(path)) : fmt.tprintf("Couldn’t save %s.", file_name(path)))
		delete(files.bytes)
		files.bytes = nil
	}
}

files_close :: proc() { delete(files.path); delete(files.bytes) }

own_path :: proc() -> string {
	path, err := os.get_executable_path(context.temp_allocator)
	return err == nil ? path : ""
}
