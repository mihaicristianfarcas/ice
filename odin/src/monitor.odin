package ice

import "base:runtime"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import sdl "vendor:sdl3"

// Looks at the system's list of connections, on a thread of its own, and hands what changed to the main thread.
//
// None of the three systems tells an ordinary program when a connection opens, so this has to look again and again: often
// while somebody watches, seldom while nobody does. It never sends anything, and it changes nothing.

LOOK_WATCHED :: 1 * time.Second
LOOK_ALONE :: 5 * time.Second
NAME_LATE :: 20 // seconds for which a connection can still get its name

// What this system lets Ice see.
Sees :: struct {
	connections: bool,
	names:       bool, // lookups and greetings
	amounts:     bool, // how much each connection moved
}

Conn_Key :: struct {
	local, remote:           Address,
	pid:                     i32,
	inode:                   u64,
	local_port, remote_port: u16,
	transport:               Transport,
}

@(private = "file")
Conn :: struct {
	id:         u64,
	look:       int, // the last one it was in
	out, inn:   u64,
	started:    Moment,
	needs_name: bool,
	needs_greeting: bool,
}

@(private = "file")
Known_Program :: struct {
	program:       ^Program,
	look:          int,
	is_identified: bool, // its file was read. Until then its connections wait in `flows` to hear what that said
	flows:         [dynamic]u64,
}

Monitor :: struct {
	mutex:      sync.Mutex, // for `events` and `is_anew`
	events:     [dynamic]Event,
	thread:     ^thread.Thread,
	wakes:      sync.Sema,
	is_watched: bool, // these two are atomic
	is_over:    bool,
	is_anew:    bool, // with `events`: the next look is the first one again
	wake_kind:  u32, // the SDL event that says there is something to take
	gives:      proc(data: rawptr, events: []Event), // instead of `events`, for the service. Owns them, and is called on this thread
	gives_to:   rawptr,
	next_id:    u64,

	conns:      map[Conn_Key]Conn,
	programs:   map[i32]Known_Program,
	icons:      map[string]^Icon,
	look:       int,
	paths:      []string, // programs from the record that want an icon, owned
	sees:       Sees,
	has_told:   bool,
	ways:       Ways,
}

EVENTS_MAX :: 100_000
ICONS_MAX :: 512

monitor_start :: proc(wake_kind: u32, first_id: u64, paths: []string = nil, body: proc(m: ^Monitor) = monitor_run, gives: proc(data: rawptr, events: []Event) = nil, gives_to: rawptr = nil) -> ^Monitor {
	m := new(Monitor)
	m.gives, m.gives_to = gives, gives_to
	m.wake_kind, m.is_watched, m.next_id, m.paths = wake_kind, true, first_id, paths
	m.thread = thread.create_and_start_with_poly_data2(m, body, proc(m: ^Monitor, body: proc(m: ^Monitor)) { body(m) })
	return m
}

monitor_stop :: proc(m: ^Monitor) {
	sync.atomic_store(&m.is_over, true)
	sync.sema_post(&m.wakes)
	thread.join(m.thread)
	thread.destroy(m.thread)
	for event in m.events do event_free(event)
	delete(m.events)
	delete(m.conns)
	for _, known in m.programs { program_free(known.program); delete(known.flows) }
	delete(m.programs)
	ways_free(&m.ways)
	for path, icon in m.icons { delete(path); icon_free(icon) }
	delete(m.icons)
	for path in m.paths do delete(path)
	delete(m.paths)
	free(m)
}

event_free :: proc(event: Event) {
	#partial switch e in event {
	case ^Flow: flow_discard(e)
	case Flow_Known: if e.program != nil do program_free(e.program)
	case:
		event := event
		wire_free(&event)
	}
}

monitor_watched :: proc(m: ^Monitor, is_watched: bool) {
	if sync.atomic_exchange(&m.is_watched, is_watched) == is_watched do return
	if is_watched do sync.sema_post(&m.wakes)
}

// Tells of everything that is open once more, as if Ice had just begun to look. From any thread.
monitor_again :: proc(m: ^Monitor) {
	{
		// What was told until now, or is being told right now, would come twice.
		sync.guard(&m.mutex)
		m.is_anew = true
		kept := 0
		for event in m.events {
			if _, is_icon := event.(Icon_Found); !is_icon { event_free(event); continue }
			m.events[kept] = event
			kept += 1
		}
		resize(&m.events, kept)
	}
	sync.sema_post(&m.wakes)
}

@(private = "file")
monitor_begin_anew :: proc(m: ^Monitor) {
	{
		sync.guard(&m.mutex)
		if !m.is_anew do return
		m.is_anew = false
	}
	clear(&m.conns)
	for _, &known in m.programs do clear(&known.flows)
	m.look, m.has_told = 0, false
}

// Everything since the last time. The caller owns the events, and frees the list.
monitor_take :: proc(m: ^Monitor) -> [dynamic]Event {
	sync.guard(&m.mutex)
	taken := m.events
	m.events = {}
	return taken
}

monitor_give :: proc(m: ^Monitor, events: []Event) {
	if len(events) == 0 do return
	if m.gives != nil { m.gives(m.gives_to, events); return }
	was_empty: bool
	{
		sync.guard(&m.mutex)
		was_empty = len(m.events) == 0
		for event in events {
			_, is_icon := event.(Icon_Found)
			if len(m.events) < EVENTS_MAX && (is_icon || !m.is_anew) do append(&m.events, event)
			else do event_free(event)
		}
	}
	// One knock is enough until somebody has answered.
	if was_empty && m.wake_kind != 0 {
		event := sdl.Event{type = sdl.EventType(m.wake_kind)}
		_ = sdl.PushEvent(&event)
	}
}

// False when it is time to stop.
monitor_rest :: proc(m: ^Monitor, watched := LOOK_WATCHED, alone := LOOK_ALONE) -> bool {
	free_all(context.temp_allocator)
	sync.sema_wait_with_timeout(&m.wakes, sync.atomic_load(&m.is_watched) ? watched : alone)
	return !sync.atomic_load(&m.is_over)
}

monitor_run :: proc(m: ^Monitor) {
	names := names_open()
	defer names_close(names)
	look: Look
	defer look_free(&look)
	for turn := 1; ; turn += 1 {
		look_clear(&look)
		monitor_begin_anew(m)
		// A cable, another network or a VPN can come later.
		if names != nil && turn % 30 == 0 do names_refresh(names)
		is_fine := sockets_look(&look)
		events := make([dynamic]Event, context.temp_allocator)
		sees := Sees{is_fine, names != nil, sockets_see_amounts()}
		if !m.has_told || sees != m.sees {
			m.sees, m.has_told = sees, true
			append(&events, sees)
		}
		if is_fine do monitor_compare(m, &look, names, now_moment(), &events)
		if turn == 1 do for path in m.paths do if icon := icon_of(m, path); icon != nil do append(&events, Icon_Found{strings.clone(path), icon})
		monitor_give(m, events[:])
		monitor_identify(m)
		if !monitor_rest(m) do break
	}
}

// Reading files can take a moment, so everybody gets to see a connection before that, and hears the rest later. What isn't
// done within a second waits for the next look.
@(private = "file")
monitor_identify :: proc(m: ^Monitor) {
	started := time.tick_now()
	for pid, &known in m.programs {
		if known.is_identified do continue
		if time.tick_since(started) > LOOK_WATCHED || sync.atomic_load(&m.is_over) do return
		known.is_identified = true
		if pid <= 0 do continue
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		program_identify(known.program)
		events := make([dynamic]Event, context.temp_allocator)
		for id in known.flows do append(&events, Flow_Known{id, program_clone(known.program)})
		delete(known.flows)
		known.flows = nil
		monitor_give(m, events[:])
	}
}

// What is new, what moved, and what is gone.
monitor_compare :: proc(m: ^Monitor, look: ^Look, names: ^Names, now: Moment, events: ^[dynamic]Event) {
	m.look += 1
	ends := make(map[Conn_Key]Conn_Key, context.temp_allocator)
	has_ends := false
	ends_of :: proc(k: Conn_Key) -> Conn_Key { k := k; k.pid, k.inode = 0, 0; return k }
	for s in look.seen {
		// Between two programs on this computer, or to everybody at once: neither goes anywhere.
		if address_is_loopback(s.remote) || address_is_multicast(s.remote) || address_is_none(s.remote) do continue
		if s.local == s.remote do continue
		key := Conn_Key{s.local, s.remote, s.pid, s.inode, s.local_port, s.remote_port, s.transport}
		conn, is_known := &m.conns[key]
		if !is_known && s.pid <= 0 && s.inode == 0 {
			// Its program has ended and it is still closing. It is the one Ice knows, not another that moved as much again.
			if !has_ends {
				has_ends = true
				for k in m.conns do ends[ends_of(k)] = k
			}
			if before, ok := ends[ends_of(key)]; ok && before in m.conns {
				_, moved := delete_key(&m.conns, before)
				m.conns[key] = moved
				conn, is_known = &m.conns[key]
			}
		}
		if !is_known {
			if len(m.conns) >= LOOK_MAX do continue
			c := Conn{id = flow_id_new(), look = m.look, out = s.out, inn = s.inn, started = now}
			f := new(Flow)
			f.id, f.started, f.last_moved = c.id, now, now
			f.local, f.remote, f.local_port, f.remote_port, f.transport = s.local, s.remote, s.local_port, s.remote_port, s.transport
			f.is_inbound = s.transport == .TCP && look.listening[{s.local_port, .TCP}]
			f.is_uncounted = !s.is_counted
			f.owner = owner_of(s.remote)
			f.was_open = m.look == 1
			f.program = program_for(m, s, f.id)
			if way, ok := way_of(&m.ways, s.local); ok do f.network, f.is_vpn = strings.clone(way.name), way.is_vpn
			// What it moved before Ice looked at all isn't something Ice saw.
			if !f.was_open {
				f.out, f.inn = s.out, s.inn
				activity_add(&f.activity, 0, s.out, s.inn)
			}
			if names != nil {
				heard := names_of(names, s)
				lookup, greeted_at := heard.lookup, heard.greeted_at
				if heard.host != "" do f.host = strings.clone(heard.host)
				f.lookup, f.hello, f.cnames = lookup, heard.hello, texts_clone(heard.aliases)
				// Ice sees a connection a moment after it began. What it saw of the beginning says when that was.
				if greeted_at > 0 {
					f.greeting, f.secured_at = true, greeted_at
					if !f.was_open do f.started = min(f.started, greeted_at)
				} else if lookup.answered_at > 0 && now - lookup.answered_at < 2 * time.duration_seconds(LOOK_ALONE) && !f.was_open {
					f.started = min(f.started, max(lookup.answered_at, now - time.duration_seconds(LOOK_ALONE)))
				}
				c.started = f.started
				c.needs_name, c.needs_greeting = f.host == "", !f.greeting && (s.transport == .TCP || s.remote_port == 443)
			}
			m.conns[key] = c
			append(events, f)
			continue
		}
		conn.look = m.look
		if s.out > conn.out || s.inn > conn.inn {
			append(events, Flow_Moved{conn.id, now, s.out - min(s.out, conn.out), s.inn - min(s.inn, conn.inn)})
			conn.out, conn.inn = max(conn.out, s.out), max(conn.inn, s.inn)
		}
		if names != nil && (conn.needs_name || conn.needs_greeting) {
			heard := names_of(names, s)
			has_name, has_greeting := conn.needs_name && heard.host != "", conn.needs_greeting && heard.greeted_at > 0
			if has_name || has_greeting {
				append(events, Flow_Named{id = conn.id, host = has_name ? strings.clone(heard.host) : "", cnames = has_name ? texts_clone(heard.aliases) : nil, lookup = has_name ? heard.lookup : {}, greeted_at = has_greeting ? heard.greeted_at : 0})
				if heard.hello != nil do append(events, Flow_Greeted{conn.id, heard.greeted_at, heard.hello})
				if has_name do conn.needs_name = false
				if has_greeting do conn.needs_greeting = false
			}
			if now - conn.started > NAME_LATE do conn.needs_name, conn.needs_greeting = false, false
		}
	}
	gone := make([dynamic]Conn_Key, context.temp_allocator)
	for key, conn in m.conns do if conn.look != m.look {
		append(events, Flow_Closed{conn.id, now})
		append(&gone, key)
	}
	for key in gone do delete_key(&m.conns, key)
	// A number can belong to another program once the first one is gone.
	for s in look.seen do if known, ok := &m.programs[s.pid]; ok do known.look = m.look
	stale := make([dynamic]i32, context.temp_allocator)
	for pid, known in m.programs do if known.look != m.look do append(&stale, pid)
	for pid in stale {
		_, known := delete_key(&m.programs, pid)
		program_free(known.program)
		delete(known.flows)
	}
}

// ── Programs ──

// What a system says about a program that runs. Texts live until the end of the look.
Facts :: struct {
	path:       string,
	name:       string, // "" when the system has none that is better than the file's
	command:    string,
	parent:     i32,
	changed_at: Moment,
	is_system:  bool,
	started_at: Moment,
	bundle_id:  string,
}

NAME_MAX :: 200
COMMAND_MAX :: 2_000

@(private = "file")
program_for :: proc(m: ^Monitor, s: Seen, flow: u64) -> ^Program {
	known, is_known := &m.programs[s.pid]
	if !is_known {
		m.programs[s.pid] = {program = program_make(m, s.pid, s.uid), look = m.look}
		known = &m.programs[s.pid]
	}
	known.look = m.look
	if !known.is_identified do append(&known.flows, flow)
	return program_clone(known.program)
}

program_clone :: proc(p: ^Program) -> ^Program {
	copied := wire_copy(p^)
	copied.icon = p.icon
	return new_clone(copied)
}

@(private = "file")
program_make :: proc(m: ^Monitor, pid: i32, uid: u32) -> ^Program {
	p := program_of(pid, uid)
	if p.path != "" && !p.is_system do p.icon = icon_of(m, p.path)
	return p
}

ANCESTORS_MAX :: 12

// Everything the kernel says about a program, which is all that a rule needs besides its signer. It has to be asked while the
// program runs. The caller owns it, and `program_identify` adds what its file says.
program_of :: proc(pid: i32, uid: u32) -> ^Program {
	facts := process_facts(pid, uid, true)
	p := new(Program)
	p.pid, p.user, p.is_system, p.changed_at, p.started_at = pid, uid, facts.is_system, facts.changed_at, facts.started_at
	file := file_name(facts.path)
	name := facts.name
	if name == "" do name = file
	p.path = visible(facts.path, 1_000, context.allocator)
	p.file_name = visible(file, NAME_MAX, context.allocator)
	p.name = visible(name, NAME_MAX, context.allocator)
	if p.name == "" { delete(p.name); p.name = strings.clone(pid <= 0 ? UNKNOWN_PROGRAM : "Unknown program") }
	p.command = visible(hide_secrets(facts.command), COMMAND_MAX, context.allocator)
	p.bundle_id = visible(facts.bundle_id, NAME_MAX, context.allocator)

	// From the direct parent up to the first process of the system.
	above := make([dynamic]Ancestor, context.temp_allocator)
	names := make([dynamic]string, context.temp_allocator)
	parent, child_started, has_names := facts.parent, facts.started_at, true
	climb: for parent > 0 && parent != pid && len(above) < ANCESTORS_MAX {
		for a in above do if a.pid == parent do break climb
		up := process_facts(parent, 0, false)
		// Somebody who started later can't have started it: the parent is gone, and its number belongs to another one now.
		if child_started > 0 && up.started_at > child_started do break
		up_name := visible(up.name != "" ? up.name : file_name(up.path), NAME_MAX)
		if up_name == "" || parent == 1 || up.is_system && len(names) == 0 && up.parent <= 1 do has_names = false
		if has_names && len(names) < 4 do append(&names, up_name)
		if up_name == "" && up.path == "" && up.parent == 0 do break
		append(&above, Ancestor{parent, up_name, up.path})
		parent, child_started = up.parent, up.started_at
	}
	if len(names) > 0 do p.parent = strings.clone(names[0])
	p.parents = strings.join(names[:], ", started by ")
	if len(above) > 0 do p.ancestry = make([]Ancestor, len(above))
	for a, i in above do p.ancestry[i] = {a.pid, strings.clone(a.name), visible(a.path, 1_000, context.allocator)}
	return p
}

file_name :: proc(path: string) -> string {
	at := strings.last_index_byte(path, '/')
	when ODIN_OS == .Windows do at = max(at, strings.last_index_byte(path, '\\'))
	return path[at + 1:]
}

icon_of :: proc(m: ^Monitor, path: string) -> ^Icon {
	key := icon_path(path)
	if key == "" do return nil
	if icon, is_known := m.icons[key]; is_known do return icon
	if len(m.icons) >= ICONS_MAX do return nil
	icon := icon_load(key)
	m.icons[strings.clone(key)] = icon
	return icon
}
