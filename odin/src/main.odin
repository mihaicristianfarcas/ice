package ice

import "base:runtime"
import "core:fmt"
import "core:math"
import "core:mem"
import "core:os"
import "core:strconv"
import "core:strings"
import sdl "vendor:sdl3"
import stbi "vendor:stb/image"

// The window, and when something is drawn in it.
//
// The system owns the loop. Ice sleeps until the pointer, the keyboard, the network or a moment it asked for wakes it, and
// draws only as long as something moves. All events that are waiting are taken at once, one clock is read for each frame,
// and only the last state is shown. While nobody can see the window nothing is drawn at all.

VERSION :: "0.1.0"

App :: struct {
	window:    ^sdl.Window,
	renderer:  ^sdl.Renderer,
	explorer:  ^Explorer,
	store:     ^Store,
	monitor:   ^Monitor,
	record:    Record,
	tray:      Tray,
	control:   ^Control,
	folder:    string, // where Ice keeps its files, "" when it keeps nothing
	settings:  Settings,
	wake_kind: u32,
	density:   f32, // of the window's own units, which are points on a Mac and pixels elsewhere
	last:      f64, // when the last frame was
	is_moving: bool, // the last frame asked for another one
	is_drawing: bool,
	is_over:   bool,
	is_hidden: bool, // the window is closed, and Ice is in the tray
	closes: bool, // with its window, also where there is a tray
	is_in_front: bool, // the window has the keyboard
	is_forgetting: bool, // Ice is being taken off this computer
	door:      ^Door, // where a second Ice knocks
	theme:     Theme_Choice,
	ctx:       runtime.Context,
	frames:    int, // for --count-frames
}

Theme_Choice :: enum { System, Light, Dark }

Options :: struct {
	is_demo:       bool,
	theme:         Theme_Choice,
	less_motion:   bool,
	counts_frames: bool,
	closes:        bool, // with its window, also where there is a tray
	forgets:       bool,
	is_background: bool, // begins in the tray
	shot:          string, // a picture instead of a window
	page:          string,
	after:         f64, // seconds between the last step and the picture
	width, height: int,
	scale:         f32,
}

app: App

HELP :: `Ice shows which apps are online and where they connect.

  ice                   open the window
  ice --forget          erase everything Ice remembers
  ice --demo            show made-up traffic, and keep nothing (with --page worst: the longest names)
  ice --theme dark      dark or light, whatever the system says
  ice --less-motion     no movement, only fades
  ice --background      begin in the menu bar or the tray, without a window
  ice --close-quits     end with the window, instead of going on in the tray
  ice service --install let the part of Ice that can hold connections back run in the background
  ice service --remove  take that away again, with all it kept
  ice --version
  ice help              ask what Ice recorded, from a terminal or an agent

For pictures without a window:
  ice --shot home.png --page home --size 1120x700 --scale 2 --after 1
  Pages: home, app, trace, stop, menu, search, look, worst, empty, icon,
         setup, general, rules, reading, certificate, notices, rule, question, read, request,
         recorded, packets, packet, conversation, older
`

// The program with a window has no console on Windows, so what is asked there goes to a second one built from the same
// source, ice-cli.exe: `-define:ICE_CONSOLE=true`.
ICE_CONSOLE :: #config(ICE_CONSOLE, false)

main :: proc() {
	if len(os.args) > 1 && os.args[1] == "service" do os.exit(service_main(os.args[2:]))
	when ODIN_OS == .Windows do if len(os.args) > 1 && os.args[1] == GUARD do os.exit(system_proxy_guard(os.args[2:]))
	if ICE_CONSOLE || command_line_wants(os.args[1:]) do os.exit(command_line_main(os.args[1:]))
	options, ok := options_read(os.args[1:])
	if !ok {
		fmt.eprint(HELP)
		os.exit(2)
	}
	if options.shot != "" {
		if !shot(options) do os.exit(1)
		return
	}
	run(options)
}

options_read :: proc(args: []string) -> (o: Options, ok: bool) {
	o.width, o.height, o.scale, o.page, o.after = WINDOW_WIDTH, WINDOW_HEIGHT, 2, "home", 1
	for i := 0; i < len(args); i += 1 {
		next :: proc(args: []string, i: ^int) -> string {
			i^ += 1
			return i^ < len(args) ? args[i^] : ""
		}
		switch args[i] {
		case "--demo": o.is_demo = true
		case "--forget": o.forgets = true
		case "--less-motion": o.less_motion = true
		case "--background": o.is_background = true
		case "--count-frames": o.counts_frames = true
		case "--close-quits": o.closes = true
		case "--theme":
			switch next(args, &i) {
			case "dark": o.theme = .Dark
			case "light": o.theme = .Light
			case: return o, false
			}
		case "--shot":
			o.shot = next(args, &i)
			if o.shot == "" do return o, false
		case "--page": o.page = next(args, &i)
		case "--after": o.after = strconv.parse_f64(next(args, &i)) or_return
		case "--scale":
			o.scale = strconv.parse_f32(next(args, &i)) or_return
			if !(o.scale >= 1 && o.scale <= 4) do return o, false
		case "--size":
			w, _, h := strings.partition(next(args, &i), "x")
			o.width, o.height = strconv.parse_int(w) or_return, strconv.parse_int(h) or_return
			if o.width < WINDOW_MIN_WIDTH || o.height < WINDOW_MIN_HEIGHT || o.width > 4_000 || o.height > 4_000 do return o, false
		case "--version":
			fmt.println(VERSION)
			os.exit(0)
		case: return o, false
		}
	}
	return o, true
}

clock_seconds :: proc() -> f64 { return f64(sdl.GetTicksNS()) / 1e9 }

quit :: proc() { app.is_over = true }

// ── The window ──

@(private = "file")
fail :: proc(what: string) {
	fmt.eprintfln("%s: %s", what, sdl.GetError())
	_ = sdl.ShowSimpleMessageBox({.ERROR}, "Ice", strings.clone_to_cstring(what, context.temp_allocator), nil)
	os.exit(1)
}

run :: proc(o: Options) {
	_ = sdl.SetAppMetadata("Ice", VERSION, "ice.odin")
	// Ice is an ordinary window: a screen may still go dark, and a compositor may keep its effects.
	_ = sdl.SetHint(sdl.HINT_VIDEO_ALLOW_SCREENSAVER, "1")
	_ = sdl.SetHint(sdl.HINT_VIDEO_X11_NET_WM_BYPASS_COMPOSITOR, "0")
	_ = sdl.SetHint(sdl.HINT_MOUSE_FOCUS_CLICKTHROUGH, "1")
	if !sdl.Init({.VIDEO}) do fail("Ice can’t open a window here")
	defer sdl.Quit()

	app.ctx = context
	app.theme = o.theme
	app.closes = o.closes
	app.wake_kind = sdl.RegisterEvents(1)
	app.store = store_make()
	next_id: u64
	demo_scenario = o.page
	if !o.is_demo {
		if folder := sdl.GetPrefPath("", "Ice Odin"); folder != nil {
			app.folder = strings.clone(string(cstring(folder)))
			sdl.free(folder)
		}
		is_mine := app.folder != "" && lock_take(strings.concatenate({app.folder, "lock"}, context.temp_allocator))
		if o.forgets {
			// Another Ice would go on writing into files that nobody can find any more.
			if !is_mine { fmt.eprintln("Ice is open. Quit it first."); os.exit(1) }
			record_erase(app.folder)
			return
		}
		if !is_mine && app.folder != "" && (o.is_background || door_knock(app.folder)) do return
		if is_mine do app.door = door_open(app.folder, app.wake_kind)
		if is_mine do reading_here_begin(app.folder, app.wake_kind)
		if app.folder != "" do app.settings = settings_read(app.folder, app.store)
		// Two at once would write over each other. The second one only shows what it sees.
		if is_mine do app.record = record_open(app.folder, app.store, &next_id)
		else { delete(app.folder); app.folder = "" }
	}

	window_open()
	ui.less_motion = o.less_motion || prefers_less_motion()
	theme_choose()
	tasks.wake_kind = app.wake_kind
	app.control = control_make(app.folder, o.is_demo)
	app.explorer = explorer_make(app.store)
	app.explorer.control = app.control
	prefs_apply(app.explorer)
	habits_restore(app.explorer)
	marks_restore(app.explorer)
	app.explorer.clock_offset = now_moment() - clock_seconds()
	ui.now = clock_seconds()
	if o.is_demo do demo_settle(app.explorer, now_moment())
	if !o.is_demo do control_link(app.explorer, app.wake_kind)
	app.monitor = monitor_start(app.wake_kind, next_id, o.is_demo ? nil : paths_wanted(app.store), o.is_demo ? demo_run : monitor_run)
	_ = sdl.AddEventWatch(draw_while_resizing, nil)
	_ = sdl.StartTextInput(app.window)
	has_tray := tray_open(&app.tray)
	app.is_hidden = o.is_background && has_tray
	if !app.is_hidden do _ = sdl.ShowWindow(app.window)
	if !app.is_hidden && !o.is_demo && !app.control.prefs.is_set_up && is_setup_unfinished(app.control) do setup_show(app.explorer)

	if !o.is_demo && app.control.prefs.serves_metrics do text_set(&app.control.metrics_problem, metrics_serve(app.explorer, true))

	loop()

	door_close(app.door)
	metrics_serve(app.explorer, false)
	// Gone at once for whoever closed it. What follows can take a second.
	_ = sdl.HideWindow(app.window)
	sdl.RemoveEventWatch(draw_while_resizing, nil)
	reading_here_end()
	reading_here_take(app.explorer)
	reading_here_free()
	if app.is_forgetting do record_erase(app.folder)
	else if app.folder != "" {
		w, h: i32
		_ = sdl.GetWindowSize(app.window, &w, &h)
		per_point := gfx.scale / app.density
		app.settings = {int(math.round(f32(w) / per_point)), int(math.round(f32(h) / per_point))}
		settings_write(app.folder, app.store, app.settings)
		record_close(&app.record, app.store, app.control.has_welcome)
	}
	if o.counts_frames do fmt.printfln("%d frames", app.frames)
	tray_close(&app.tray)
	explorer_free(app.explorer)
	control_free(app.control)
	files_close()
	store_free(app.store)
	monitor_stop(app.monitor)
	ui_close()
	gfx_close()
	sdl.DestroyRenderer(app.renderer)
	sdl.DestroyWindow(app.window)
}

@(private = "file")
window_open :: proc() {
	app.window = sdl.CreateWindow("Ice", WINDOW_WIDTH, WINDOW_HEIGHT, {.RESIZABLE, .HIGH_PIXEL_DENSITY, .HIDDEN})
	if app.window == nil do fail("Ice can’t open a window here")
	app.density = max(0.5, sdl.GetWindowPixelDensity(app.window))
	scale := scale_now()
	// Elsewhere than on a Mac a window is measured in pixels, whatever size the reader chose for text.
	per_point := scale / app.density
	width, height := app.settings.width, app.settings.height
	if width < WINDOW_MIN_WIDTH || height < WINDOW_MIN_HEIGHT || width > 10_000 || height > 10_000 do width, height = WINDOW_WIDTH, WINDOW_HEIGHT
	w, h := i32(f32(width) * per_point), i32(f32(height) * per_point)
	x, y: i32 = sdl.WINDOWPOS_CENTERED, sdl.WINDOWPOS_CENTERED
	// Never past a small screen, and in the middle with the frame counted, or the title bar would be above the top.
	screen: sdl.Rect
	if sdl.GetDisplayUsableBounds(sdl.GetDisplayForWindow(app.window), &screen) {
		top, left, bottom, right: i32
		_ = sdl.GetWindowBordersSize(app.window, &top, &left, &bottom, &right) // all 0 where nobody knows yet
		w, h = min(w, screen.w - left - right), min(h, screen.h - top - bottom)
		x = screen.x + left + (screen.w - left - right - w) / 2
		y = screen.y + top + (screen.h - top - bottom - h) / 2
	}
	_ = sdl.SetWindowSize(app.window, w, h)
	_ = sdl.SetWindowPosition(app.window, x, y)
	_ = sdl.SetWindowMinimumSize(app.window, i32(WINDOW_MIN_WIDTH * per_point), i32(WINDOW_MIN_HEIGHT * per_point))
	when ODIN_OS == .Darwin {
		window_dress(sdl.GetPointerProperty(sdl.GetWindowProperties(app.window), sdl.PROP_WINDOW_COCOA_WINDOW_POINTER, nil))
	}
	icon_set()
	app.renderer = sdl.CreateRenderer(app.window, nil)
	if app.renderer == nil do fail("Ice can’t draw here")
	_ = sdl.SetRenderVSync(app.renderer, 1)
	if !gfx_open(app.renderer, scale) do fail("Ice can’t draw here")
}

@(private = "file")
scale_now :: proc() -> f32 {
	s := sdl.GetWindowDisplayScale(app.window)
	return s > 0 ? clamp(s, 0.5, 8) : 1
}

theme_choose :: proc() {
	is_dark := app.theme == .Dark || app.theme == .System && sdl.GetSystemTheme() != .LIGHT
	theme = is_dark ? colors_dark() : colors_light()
}

// A line that goes through a slab of ice, from Ice/Assets.xcassets/IceMark.imageset, on a dark tile.
ICON_SIZE :: 128
// Shapes whose corners go around in one direction, in the 18 points of Ice's marks.
shape_cover :: proc(parts: [][][2]f32, at: [2]f32) -> bool {
	outer: for part in parts {
		for from, k in part {
			to := part[(k + 1) % len(part)]
			if (to.x - from.x) * (at.y - from.y) - (to.y - from.y) * (at.x - from.x) < 0 do continue outer
		}
		return true
	}
	return false
}

shape_pixels :: proc(parts: [][][2]f32, n: int, shade: u8) -> []u8 {
	pixels := make([]u8, n * n * 4, context.temp_allocator)
	for y in 0 ..< n do for x in 0 ..< n {
		cover: f32
		for i in 0 ..< 16 do if shape_cover(parts, {(f32(x) + (f32(i % 4) + 0.5) / 4) / f32(n) * 18, (f32(y) + (f32(i / 4) + 0.5) / 4) / f32(n) * 18}) do cover += 1.0 / 16
		at := (y * n + x) * 4
		pixels[at], pixels[at + 1], pixels[at + 2], pixels[at + 3] = shade, shade, shade, u8(cover * 255 + 0.5)
	}
	return pixels
}

icon_pixels :: proc() -> []u8 {
	N :: ICON_SIZE
	parts := [][][2]f32{
		{{9, 2}, {16.5, 2}, {12.5, 10}, {6.5, 7}},
		{{9, 17}, {1.5, 17}, {5.5, 9}, {11.5, 12}},
		{{0, 7}, {6.5, 7}, {5.5, 9}, {0, 9}},
		{{18, 12}, {11.5, 12}, {12.5, 10}, {18, 10}},
	}
	pixels := make([]u8, N * N * 4, context.temp_allocator)
	for y in 0 ..< N do for x in 0 ..< N {
		tile, mark_cover: f32
		for i in 0 ..< 16 {
			px, py := f32(x) + (f32(i % 4) + 0.5) / 4, f32(y) + (f32(i / 4) + 0.5) / 4
			dx, dy := max(0, abs(px - N / 2) - 34), max(0, abs(py - N / 2) - 34)
			if math.hypot(dx, dy) > 24 do continue
			tile += 1.0 / 16
			// The mark fills 60 of the 128 pixels.
			at := [2]f32{(px - 34) / 60 * 18, (py - 34) / 60 * 18 + 0.5}
			if shape_cover(parts, at) do mark_cover += 1.0 / 16
		}
		if tile <= 0 do continue
		c := mix_color(colors_dark().page, colors_dark().text, clamp(mark_cover / tile, 0, 1))
		for k in 0 ..< 3 do pixels[(y * N + x) * 4 + k] = u8(c[k] * 255 + 0.5)
		pixels[(y * N + x) * 4 + 3] = u8(tile * 255 + 0.5)
	}
	return pixels
}

@(private = "file")
icon_set :: proc() {
	surface := sdl.CreateSurfaceFrom(ICON_SIZE, ICON_SIZE, .RGBA32, raw_data(icon_pixels()), ICON_SIZE * 4)
	if surface == nil do return
	_ = sdl.SetWindowIcon(app.window, surface)
	sdl.DestroySurface(surface)
}

@(private = "file")
paths_wanted :: proc(s: ^Store) -> []string {
	paths := make([dynamic]string)
	seen := make(map[string]bool, context.temp_allocator)
	#reverse for f in s.flows {
		if f.program.is_system || f.program.path in seen || len(paths) >= ICONS_MAX / 2 do continue
		seen[f.program.path] = true
		append(&paths, strings.clone(f.program.path))
	}
	return paths[:]
}

// Ice goes on watching from the tray.
window_hide :: proc() {
	app.is_hidden, app.is_moving = true, false
	menu_close()
	_ = sdl.HideWindow(app.window)
}

window_show :: proc() {
	app.is_hidden, app.last = false, 0
	_ = sdl.ShowWindow(app.window)
	_ = sdl.RaiseWindow(app.window)
}

@(private = "file")
watched_say :: proc(is_seen: bool) {
	@(static) said := true
	if app.control.link == nil || said == is_seen do return
	said = is_seen
	link_send(app.control.link, Set_Watched{is_seen})
}

// What follows from what came in: whatever is new to look at is told, and the words in the tray keep up.
@(private = "file")
after_events :: proc(e: ^Explorer) {
	s := e.store
	now := explorer_now(e)
	if s.judges_again {
		s.judges_again = false
		store_judge_all(s, now)
		s.version += 1
	}
	for id in s.noticed do if f := store_flow(s, id); f != nil do notices_add(e, f, now)
	clear(&s.noticed)
	tray_update(e)
}

@(private = "file")
task_done :: proc(e: ^Explorer, t: ^Task) {
	c := e.control
	switch t.kind {
	case .None, .Set_Login:
	case .Install: setup_installed(e, t.problem)
	case .Remove: remove_done(e, t.problem)
	case .Trust: trust_done(e, t.problem)
	case .Untrust: text_set(&c.reading_problem, t.problem)
	case .Check_Update: update_checked(e, t)
	case .Take_List:
		if t.problem != "" do text_set(&c.list_problem, fmt.tprintf("Couldn’t read %s. %s", t.name, t.problem))
		else do own_list_add(e, t.sites)
	case .Read_Older:
		if t.older == nil do break
		older_free(e.older)
		e.older, t.older = t.older, nil
		e.next_fold = 0
		explorer_refresh(e, true)
	}
	ui.again = true
}

// ── The loop ──

@(private = "file")
is_visible :: proc() -> bool { return !app.is_hidden && sdl.GetWindowFlags(app.window) & {.HIDDEN, .MINIMIZED, .OCCLUDED} == {} }

@(private = "file")
loop :: proc() {
	app.record.saved_at = clock_seconds()
	for !app.is_over {
		event: sdl.Event
		got: bool
		is_seen := is_visible()
		monitor_watched(app.monitor, is_seen && (app.control.sight.is_alone || app.control.is_demo))
		watched_say(is_seen)
		switch {
		case app.is_moving && is_seen:
			// Bars that slide are fine with 60 frames a second. Everything else gets as many as the screen shows.
			got = ui.only_bars ? sdl.WaitEventTimeout(&event, 10) : sdl.PollEvent(&event)
		case:
			// Something is due: the next step of what moves by itself, a notification while nobody sees the window, or the
			// record, which is written every now and then.
			now := clock_seconds()
			rest := -1.0
			if is_seen && ui.wake_after > 0 do rest = max(0, app.last + ui.wake_after - now)
			else if !is_seen && ui.wake_at > 0 do rest = clamp(ui.wake_at - now, 0.05, 3_600)
			if due := record_due(&app.record, app.store, now); due >= 0 do rest = rest < 0 ? due : min(rest, due)
			if due := sight_due(app.control, now); due >= 0 do rest = rest < 0 ? due : min(rest, due)
			switch {
			case rest < 0: got = sdl.WaitEvent(&event)
			case rest > 0: got = sdl.WaitEventTimeout(&event, i32(math.ceil(min(rest, 3_600) * 1000)))
			case: got = sdl.PollEvent(&event)
			}
		}
		for got {
			handle(&event)
			got = sdl.PollEvent(&event)
		}
		if app.is_over do break
		ui.now = max(ui.now, clock_seconds())
		if ui.wake_at > 0 && ui.now >= ui.wake_at do ui.wake_at = 0
		control_tick(app.explorer)
		if is_visible() do frame()
		if now := clock_seconds(); record_due(&app.record, app.store, now) == 0 do record_save(&app.record, app.store, now)
		free_all(context.temp_allocator)
	}
}

@(private = "file")
points :: proc(v: f32) -> f32 { return v * app.density / gfx.scale }

@(private = "file")
handle :: proc(event: ^sdl.Event) {
	#partial switch event.type {
	case .QUIT: app.is_over = true
	// Ice goes on without its window, where there is a mark that leads back to it.
	case .WINDOW_CLOSE_REQUESTED: if app.tray.tray != nil && !app.closes do window_hide(); else do app.is_over = true
	case .WINDOW_FOCUS_GAINED, .WINDOW_FOCUS_LOST: app.is_in_front = event.type == .WINDOW_FOCUS_GAINED
	case .MOUSE_MOTION: ui_mouse_move(points(event.motion.x), points(event.motion.y))
	case .WINDOW_MOUSE_LEAVE: ui_mouse_leave()
	case .MOUSE_BUTTON_DOWN:
		if event.button.button == sdl.BUTTON_LEFT { ui_mouse_down(points(event.button.x), points(event.button.y)); settle() }
		// The button on the side of a mouse that means back everywhere else.
		if event.button.button == sdl.BUTTON_X1 && len(ui.sheets) == 0 { back(app.explorer); settle() }
	case .MOUSE_BUTTON_UP: if event.button.button == sdl.BUTTON_LEFT { ui_mouse_up(points(event.button.x), points(event.button.y)); settle() }
	case .MOUSE_WHEEL:
		ui_mouse_move(points(event.wheel.mouse_x), points(event.wheel.mouse_y))
		y := event.wheel.y
		// A trackpad sends parts of a step, a wheel whole ones.
		ui.wheel_is_smooth = ODIN_OS == .Darwin || y != math.trunc(y)
		ui.wheel += y * (ODIN_OS == .Darwin ? 10 : SCROLL_NOTCH)
	case .KEY_DOWN: key_down(event.key)
	case .TEXT_INPUT:
		explorer_type(app.explorer, string(event.text.text))
		settle()
	case .TEXT_EDITING:
		delete(ui.editing)
		ui.editing = strings.clone(string(event.edit.text))
	case .SYSTEM_THEME_CHANGED: theme_choose()
	case .RENDER_TARGETS_RESET, .RENDER_DEVICE_RESET: gfx_reset()
	case .WINDOW_DISPLAY_SCALE_CHANGED, .WINDOW_PIXEL_SIZE_CHANGED:
		app.density = max(0.5, sdl.GetWindowPixelDensity(app.window))
		gfx_rescale(scale_now())
	case .WINDOW_EXPOSED, .WINDOW_SHOWN, .WINDOW_RESTORED: app.last = 0
	case:
		if u32(event.type) == app.wake_kind do events_take()
	}
}

@(private = "file")
events_take :: proc() {
	e := app.explorer
	ui.now = max(ui.now, clock_seconds())
	control_take(e)
	reading_here_take(e)
	done := tasks_take()
	defer delete(done)
	for t in done { task_done(e, t); task_free(t) }
	files_take(e)
	packets_tick(e)
	tray_act(e)
	if door_answer(app.door) do window_show()
	events := monitor_take(app.monitor)
	defer delete(events)
	// What the service sees, the monitor doesn’t have to look for. Only its icons are still needed.
	for event in events {
		_, is_icon := event.(Icon_Found)
		if !app.control.is_demo && !app.control.sight.is_alone && !is_icon || reading_here_hides(event) do event_free(event)
		else do store_apply(app.store, event)
	}
	after_events(e)
	metrics_attend(app.store, app.store.started[:])
	clear(&app.store.started)
}

@(private = "file")
key_down :: proc(k: sdl.KeyboardEvent) {
	press: Key_Press
	press.shift, press.alt = k.mod & sdl.KMOD_SHIFT != {}, k.mod & sdl.KMOD_ALT != {}
	press.command = k.mod & (ODIN_OS == .Darwin ? sdl.KMOD_GUI : sdl.KMOD_CTRL) != {}
	switch k.key {
	case sdl.K_ESCAPE: press.key = .Escape
	case sdl.K_RETURN, sdl.K_KP_ENTER: press.key = .Enter
	case sdl.K_TAB: press.key = .Tab
	case sdl.K_UP: press.key = .Up
	case sdl.K_DOWN: press.key = .Down
	case sdl.K_LEFT: press.key = .Left
	case sdl.K_RIGHT: press.key = .Right
	case sdl.K_HOME: press.key = .Home
	case sdl.K_END: press.key = .End
	case sdl.K_PAGEUP: press.key = .Page_Up
	case sdl.K_PAGEDOWN: press.key = .Page_Down
	case sdl.K_BACKSPACE: press.key = .Backspace
	case sdl.K_DELETE: press.key = .Delete
	case:
		if u32(k.key) < 0x20 || u32(k.key) > 0x10ffff do return
		press.key, press.letter = .Letter, rune(k.key)
	}
	// While an input method puts a word together, these keys are its own.
	if ui.editing != "" && !press.command do return
	if press.command && press.key == .Letter {
		switch press.letter {
		case 'q': app.is_over = true; return
		case 'w': if app.tray.tray != nil && !app.closes do window_hide(); else do app.is_over = true; return
		}
	}
	// Letters without Ctrl or Cmd arrive as text, after the layout and the dead keys have had their say.
	if press.key == .Letter && !press.command && press.letter != ' ' do return
	if !ui_key(press) && !(press.key == .Letter && !press.command) do explorer_key(app.explorer, press)
	settle()
}

// A click is answered at once, also when the next event is already waiting: that one has to meet what this one left behind.
@(private = "file")
settle :: proc() {
	for _ in 0 ..< 6 {
		build(f32(gfx.size.x), f32(gfx.size.y))
		if !ui.again do break
		ui.dt = 0
	}
}

@(private = "file")
build :: proc(width, height: f32) {
	if width <= 0 || height <= 0 do return
	gfx_begin(width, height)
	ui_begin()
	view_all(app.explorer)
	ui_end()
}

@(private = "file")
frame :: proc() {
	if app.is_drawing do return
	app.is_drawing = true
	defer app.is_drawing = false
	now := clock_seconds()
	// After a rest the first step is a small one: nothing jumps because nobody was looking.
	ui.dt = app.is_moving ? f32(clamp(now - app.last, 0.001, 0.05)) : 1.0 / 120
	ui.now, app.last = now, now
	app.explorer.clock_offset = now_moment() - now

	w, h: i32
	_ = sdl.GetWindowSizeInPixels(app.window, &w, &h)
	if w <= 0 || h <= 0 do return
	frame_build(f32(w) / gfx.scale, f32(h) / gfx.scale)
	gfx_end(theme.page)
	_ = sdl.RenderPresent(app.renderer)
	cursor_show()
	app.is_moving = ui.moves
	app.frames += 1
}

// What a click led to is on screen in the same frame, not one later.
frame_build :: proc(width, height: f32) {
	moves, only_bars, wake_after := false, true, 0.0
	for _ in 0 ..< 8 {
		build(width, height)
		moves |= ui.moves
		only_bars &= ui.only_bars
		if ui.wake_after > 0 && (wake_after == 0 || ui.wake_after < wake_after) do wake_after = ui.wake_after
		if !ui.again && !gfx.is_full do break
		ui.dt = 0
	}
	ui.moves, ui.only_bars, ui.wake_after = moves, only_bars, wake_after
}

// While an edge of the window is dragged, macOS and Windows keep the loop to themselves. This is called from inside of it.
@(private = "file")
draw_while_resizing :: proc "c" (_: rawptr, event: ^sdl.Event) -> bool {
	if event.type != .WINDOW_EXPOSED || !sdl.IsMainThread() do return true
	context = app.ctx
	if app.explorer != nil && app.window != nil && event.window.data1 == 1 {
		frame()
	}
	return true
}

// ── Pictures ──

// The same frames as in the window, on a clock of its own and drawn without a graphics card. Two pictures of the same page
// are the same on every run.
SHOT_MOMENT :: 1_788_271_200 // 1 September 2026, 14:00 in UTC

shot :: proc(o: Options) -> bool {
	if o.page == "icon" do return stbi.write_png(strings.clone_to_cstring(o.shot, context.temp_allocator), ICON_SIZE, ICON_SIZE, 4, raw_data(icon_pixels()), ICON_SIZE * 4) != 0
	w, h := i32(f32(o.width) * o.scale), i32(f32(o.height) * o.scale)
	surface := sdl.CreateSurface(w, h, .RGBA32)
	if surface == nil do return false
	defer sdl.DestroySurface(surface)
	app.renderer = sdl.CreateSoftwareRenderer(surface)
	if app.renderer == nil || !gfx_open(app.renderer, o.scale) {
		fmt.eprintln("Ice can’t draw here:", sdl.GetError())
		return false
	}
	defer sdl.DestroyRenderer(app.renderer)
	defer gfx_close()
	app.theme = o.theme == .System ? .Dark : o.theme
	theme_choose()
	ui.less_motion = o.less_motion
	app.store = store_make()
	app.control = control_make("", true)
	app.explorer = explorer_make(app.store)
	app.explorer.control = app.control
	prefs_apply(app.explorer)
	random := rand_seeded()
	context.random_generator = random
	if o.page != "empty" {
		demo := demo_make(o.page == "worst", SHOT_MOMENT)
		events := make([dynamic]Event, context.temp_allocator)
		demo_past(demo, SHOT_MOMENT, &events)
		m := new(Monitor)
		demo_icons(m, demo, &events)
		for event in events do store_apply(app.store, event)
		demo_settle(app.explorer, SHOT_MOMENT)
	}
	width, height := f32(o.width), f32(o.height)
	ui.now = 100
	step :: proc(seconds, width, height: f64) {
		for t := 0.0; t < seconds; t += 1.0 / 60 {
			ui.dt = 1.0 / 60
			ui.now += 1.0 / 60
			app.explorer.clock_offset = SHOT_MOMENT - 100
			frame_build(f32(width), f32(height))
		}
	}
	step(2, f64(width), f64(height))
	e := app.explorer
	open_scope :: proc(e: ^Explorer) {
		for line, i in e.board.lines do if _, is_scope := line.opens.(Scope); is_scope && !line.app.is_system { open_line(e, i); return }
	}
	switch o.page {
	case "home", "worst", "empty":
	case "app": open_scope(e)
	case "trace", "stop":
		// A single connection from the first app's page.
		open_scope(e)
		step(2, f64(width), f64(height))
		for depth := 0; depth < 3; depth += 1 {
			p := current_page(e)
			if p == nil || p.is_trace do break
			open_line(e, 0)
			step(2, f64(width), f64(height))
		}
		if p := current_page(e); o.page == "stop" && p != nil && p.is_trace do go_to_stop(p, .Connected)
	case "look": show_filter(e, .To_Look_At)
	case "search": explorer_type(e, "example.org")
	case "read", "request":
		flow_open(e, DEMO_READ, .Talked)
		if p := current_page(e); o.page == "request" && p != nil do inside_open(p, 101, 0)
	case "question": demo_ask(e, explorer_now(e))
	case "setup": setup_show(e)
	case "packets", "packet", "conversation", "recorded":
		if o.page == "recorded" { flow_open(e, DEMO_READ, .Talked); record_packets(e, store_flow(e.store, DEMO_READ)) }
		else { packets_show(e); record_packets(e, store_flow(e.store, DEMO_READ)) }
		packets_tick(e)
		step(1, f64(width), f64(height))
		if o.page == "packet" || o.page == "conversation" {
			p := packets_of(e)
			packets_select(p, packets_visible_row(p, 3))
			e.packets.is_open, e.packets.layer = true, -1
			if o.page == "conversation" do e.packets.says_all = packets_follow(p) != nil
		}
	case "general": settings_show(e, .General)
	case "rules": settings_show(e, .Rules)
	case "reading": settings_show(e, .Reading)
	case "certificate":
		// Not a real one, which would be another one on every run.
		app.control.authority.certificate = transmute([]u8)strings.clone("A certificate for a picture")
		settings_show(e, .Reading)
		e.settings.shows_certificate = true
	case "older":
		// Demo traffic is never old enough for that, so this has an app from it and a place of its own.
		show_span(e, .Week)
		e.older = older_demo(e, SHOT_MOMENT)
		step(2, f64(width), f64(height))
		open_scope(e)
		step(2, f64(width), f64(height))
		if p := current_page(e); p != nil do for line, i in p.board.lines do if s, is_scope := line.opens.(Scope); is_scope && s.kind == .Pair { open_line(e, i); break }
	case "notices": settings_show(e, .Notices)
	case "rule": settings_show(e, .Rules); step(1, f64(width), f64(height)); rule_sheet_open(e)
	case "menu":
		ui_mouse_down(width - MARGIN - 8, HEAD_TOP + HEADING / 2 + 4)
		ui_mouse_up(width - MARGIN - 8, HEAD_TOP + HEADING / 2 + 4)
	case:
		fmt.eprint(HELP)
		return false
	}
	step(o.after, f64(width), f64(height))
	gfx_end(theme.page)
	_ = sdl.RenderPresent(app.renderer)
	// The surface's rows can be longer than what is drawn.
	pixels := make([]u8, int(w * h * 4))
	defer delete(pixels)
	for y in 0 ..< int(h) do mem.copy(&pixels[y * int(w) * 4], rawptr(uintptr(surface.pixels) + uintptr(y * int(surface.pitch))), int(w) * 4)
	return stbi.write_png(strings.clone_to_cstring(o.shot, context.temp_allocator), w, h, 4, raw_data(pixels), w * 4) != 0
}
