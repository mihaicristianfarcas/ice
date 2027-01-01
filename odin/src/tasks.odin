package ice

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import "core:thread"
import sdl "vendor:sdl3"

// What takes long, or waits for an answer from the system, happens on a thread of its own. When it is done the main
// thread hears about it, and nothing else ever touches what the window shows.

TASKS_MAX :: 8

Task_Kind :: enum u8 { None, Install, Remove, Trust, Untrust, Check_Update, Take_List, Set_Login, Read_Older }

Task :: struct {
	kind:    Task_Kind,
	input:   string, // both owned
	name:    string,
	problem: string, // in words for the reader, "" when it worked
	text:    string,
	bytes:   []u8,
	sites:   []string, // from a list the reader brought
	older:   ^Older,
	run:     proc(t: ^Task),
	thread:  ^thread.Thread,
}

Tasks :: struct {
	mutex:     sync.Mutex, // for `done`
	done:      [dynamic]^Task,
	running:   [Task_Kind]int, // main thread only
	count:     int,
	wake_kind: u32,
}

tasks: Tasks

task_is_running :: proc(kind: Task_Kind) -> bool { return tasks.running[kind] > 0 }

// With made-up traffic Ice leaves the computer alone: it installs nothing, trusts nothing, downloads nothing. The tests
// click on everything there is, so this is also what makes them safe to run.
may_change_things :: proc(e: ^Explorer) -> bool {
	if !e.control.is_demo do return true
	say(e, "This is made-up traffic, so Ice changes nothing here.")
	return false
}

// False when as much is going on already as may.
task_start :: proc(kind: Task_Kind, run: proc(t: ^Task), input := "", name := "") -> bool {
	if app.control != nil && app.control.is_demo && kind != .Take_List && !may_change_things(app.explorer) do return false
	if tasks.count >= TASKS_MAX || tasks.running[kind] > 0 do return false
	t := new(Task)
	t.kind, t.run, t.input, t.name = kind, run, strings.clone(input), strings.clone(name)
	tasks.count += 1
	tasks.running[kind] += 1
	ui.again = true
	t.thread = thread.create_and_start_with_poly_data(t, proc(t: ^Task) {
		t.run(t)
		free_all(context.temp_allocator)
		{
			sync.guard(&tasks.mutex)
			append(&tasks.done, t)
		}
		if tasks.wake_kind != 0 {
			event := sdl.Event{type = sdl.EventType(tasks.wake_kind)}
			_ = sdl.PushEvent(&event)
		}
	})
	return true
}

// Reading a list takes a moment when it is long, so it never happens where the window is drawn.
list_take :: proc(e: ^Explorer, name, text: string) {
	has_begun := task_start(.Take_List, proc(t: ^Task) { t.sites = list_read(t.input) }, text, name)
	if has_begun do text_set(&e.control.list_problem, fmt.tprintf("Reading %s", name))
}

list_take_file :: proc(e: ^Explorer, path: string) {
	has_begun := task_start(.Take_List, proc(t: ^Task) {
		if info, err := os.stat(t.input, context.temp_allocator); err != nil || info.size > LIST_BYTES_MAX {
			t.problem = strings.clone(err != nil ? "The file can’t be opened." : "The file is too long.")
			return
		}
		bytes, err := os.read_entire_file(t.input, context.allocator)
		defer delete(bytes)
		if err != nil do t.problem = strings.clone("The file can’t be opened.")
		else do t.sites = list_read(string(bytes))
	}, path, file_name(path))
	if has_begun do text_set(&e.control.list_problem, fmt.tprintf("Reading %s", file_name(path)))
}

list_take_web :: proc(e: ^Explorer, name, url: string) {
	if !may_change_things(e) do return
	has_begun := task_start(.Take_List, proc(t: ^Task) {
		bytes, problem := web_fetch(t.input, LIST_BYTES_MAX)
		defer delete(bytes)
		t.problem = problem
		if problem == "" do t.sites = list_read(string(bytes))
	}, url, name)
	if has_begun do text_set(&e.control.list_problem, fmt.tprintf("Downloading %s", name))
}

// Those that are over. The caller hands each to `task_free`.
tasks_take :: proc() -> [dynamic]^Task {
	sync.guard(&tasks.mutex)
	done := tasks.done
	tasks.done = {}
	return done
}

task_free :: proc(t: ^Task) {
	thread.join(t.thread)
	thread.destroy(t.thread)
	tasks.count -= 1
	tasks.running[t.kind] -= 1
	delete(t.input); delete(t.name); delete(t.problem); delete(t.text); delete(t.bytes)
	list_free(t.sites)
	older_free(t.older)
	free(t)
}
