package ice

import "base:runtime"
import "core:container/queue"
import "core:fmt"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import sdl "vendor:sdl3"

// The packets of a recording, and what the reader does with them: the state behind the packets window, without any drawing.
//
// It belongs to the main thread. Packets are taken apart and asked about in `packets_work`, a few milliseconds of it in each
// frame, so neither a burst nor a new question for 50,000 packets holds one up. Only files are read and written elsewhere.

PACKETS_MAX :: 50_000
PACKETS_BYTES_MAX :: 256 * 1024 * 1024 // large packets fill the memory long before there are so many of them
PACKETS_BUDGET :: 4 * time.Millisecond
@(private = "file")
COUNTS_PAUSE :: 250 * time.Millisecond // nobody reads numbers that change faster
@(private = "file")
TOP :: 10

// A packet, taken apart and described. Nothing in it changes any more, and it is freed when nobody uses it.
Packet_Row :: struct {
	using packet: Captured, // owned, but `program` and `network` are pieces of `text`
	layers:       Packet_Layers,
	summary:      Packet_Summary, // pieces of `text`
	text:         []u8,
	since:        f64, // seconds after the first one
	uses:         int, // main thread only
}

// What the quick choice above the list offers.
Packet_Kind :: enum u8 { Every, With_Data, Tcp, Udp, Http, Tls, Dns, Arp, Icmp, Wifi, Damaged }
@(rodata)
PACKET_KINDS := [Packet_Kind]string{
	.Every = "Every kind", .With_Data = "With data", .Tcp = "TCP", .Udp = "UDP", .Http = "HTTP", .Tls = "TLS", .Dns = "DNS",
	.Arp = "ARP", .Icmp = "ICMP", .Wifi = "Wi-Fi", .Damaged = "Damaged",
}
@(rodata)
PACKET_CHANNELS := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 36, 40, 44, 48, 149, 153, 157, 161}

// Counted over the packets that are shown.
Packet_Sum :: struct { name: string, packets, bytes: int, share: f64 } // the share of all packets
Packet_Counts :: struct {
	packets, bytes:         int,
	kinds:                  []Packet_Sum, // the most packets first
	destinations, programs: []Packet_Sum, // the ten with the most bytes
}

@(private = "file")
Sums :: map[string][2]int // packets and bytes. The names are owned

Packets :: struct {
	allocator:      runtime.Allocator,
	wake_kind:      u32,
	rows:           queue.Queue(^Packet_Row), // their numbers follow each other without a gap
	shown:          queue.Queue(u64), // numbers of rows
	waiting:        queue.Queue(Captured), // not taken apart yet. Owned
	bytes:          int, // of the rows
	waiting_bytes:  int,
	last_number:    u64,
	first_at:       Moment, // 0 until there is a packet
	judged:         u64, // up to this number the filter was asked
	missed:         int, // came while it was paused
	left_out:       int, // came faster than they could be taken apart
	is_paused:      bool,
	has_programs:   bool, // some packet says whose it is

	kind:           Packet_Kind,
	filter:         Packet_Filter,
	filter_problem: string, // owned, "" when the filter is fine

	selected:       ^Packet_Row, // may have left the list
	conversation:   ^Conversation,
	status:         Capture_Status, // owned
	problem:        string, // the last thing that went wrong, for the reader. Owned

	total:          [2]int,
	kinds, destinations, programs: Sums,
	counts:         Packet_Counts, // owned
	counts_are_old: bool,
	counted_at:     time.Tick,

	// For the next recording, see `packets_config`.
	network:        string, // owned, "" for the one the system prefers
	networks:       []Capture_Network, // owned
	recording_filter, recording_problem: string, // owned
	is_monitor, is_promiscuous: bool,
	channel:        int, // 0: all in turn

	inbox:          Packets_Inbox,
	jobs:           [dynamic]^Packets_Job,
}

// Where a recording in this very process puts things, on its thread.
@(private = "file")
Packets_Inbox :: struct {
	mutex:      sync.Mutex, // for everything in here
	packets:    [dynamic]Captured, // owned
	bytes:      int,
	left_out:   int,
	status:     Capture_Status, // owned
	has_status: bool,
}

// ── The beginning and the end ──

// `wake_kind`: the SDL event that says `packets_work` has something to do, 0 for none.
packets_make :: proc(wake_kind: u32) -> ^Packets {
	p := new(Packets)
	p.allocator, p.wake_kind = context.allocator, wake_kind
	queue.init(&p.rows)
	queue.init(&p.shown)
	queue.init(&p.waiting)
	makers_prepare()
	packets_networks_look(p)
	return p
}

// A recording that uses `packets_outlet` has to be stopped before.
packets_free :: proc(p: ^Packets) {
	context.allocator = p.allocator
	for job in p.jobs do sync.atomic_store(&job.is_unwanted, true)
	for job in p.jobs do job_end(p, job)
	delete(p.jobs)
	packets_clear(p)
	queue.destroy(&p.rows)
	queue.destroy(&p.shown)
	queue.destroy(&p.waiting)
	delete(p.kinds)
	delete(p.destinations)
	delete(p.programs)
	packet_filter_free(&p.filter)
	for text in ([]string{p.filter_problem, p.problem, p.network, p.recording_filter, p.recording_problem}) do delete(text)
	wire_free(&p.status)
	wire_free(&p.networks)
	delete(p.inbox.packets)
	wire_free(&p.inbox.status)
	free(p)
}

packets_clear :: proc(p: ^Packets) {
	context.allocator = p.allocator
	for job in p.jobs do if job.kind == .Open do sync.atomic_store(&job.is_unwanted, true)
	{
		sync.guard(&p.inbox.mutex)
		for &c in p.inbox.packets do captured_free(&c)
		clear(&p.inbox.packets)
		p.inbox.bytes, p.inbox.left_out = 0, 0
	}
	for queue.len(p.waiting) > 0 {
		c := queue.pop_front(&p.waiting)
		captured_free(&c)
	}
	for queue.len(p.rows) > 0 do row_release(queue.pop_front(&p.rows))
	queue.clear(&p.shown)
	packets_select(p, nil)
	conversation_free(p.conversation)
	p.conversation = nil
	p.bytes, p.waiting_bytes, p.last_number, p.judged, p.missed, p.left_out = 0, 0, 0, 0, 0, 0
	p.first_at, p.has_programs = 0, false
	counts_clear(p)
	counts_make(p)
	text_set(&p.problem, "")
}

@(private = "file")
captured_free :: proc(c: ^Captured) {
	delete(c.program)
	delete(c.network)
	delete(c.bytes)
}

@(private = "file")
row_release :: proc(row: ^Packet_Row) {
	row.uses -= 1
	if row.uses > 0 do return
	packet_layers_free(&row.layers)
	delete(row.bytes)
	delete(row.text)
	free(row)
}

@(private = "file")
text_set :: proc(to: ^string, text: string) {
	fresh := strings.clone(text)
	delete(to^)
	to^ = fresh
}

// ── What comes in ──

// Copies them. While it is paused they are only counted.
packets_give :: proc(p: ^Packets, packets: []Captured) {
	context.allocator = p.allocator
	for c in packets do packets_take(p, captured_clone(c))
}

@(private = "file")
captured_clone :: proc(c: Captured) -> Captured {
	c := c
	c.bytes = slice.clone(c.bytes[:min(len(c.bytes), PACKET_FILE_PACKET_MAX)])
	c.program = strings.clone(c.program[:min(len(c.program), 4 * NAME_MAX)])
	c.network = strings.clone(c.network[:min(len(c.network), NAME_MAX)])
	return c
}

@(private = "file")
packets_take :: proc(p: ^Packets, c: Captured) {
	c := c
	if p.is_paused {
		p.missed += 1
		captured_free(&c)
		return
	}
	queue.push_back(&p.waiting, c)
	p.waiting_bytes += len(c.bytes)
	for queue.len(p.waiting) > PACKETS_MAX || p.waiting_bytes > PACKETS_BYTES_MAX {
		// They would leave the list again before anyone saw them.
		old := queue.pop_front(&p.waiting)
		p.waiting_bytes -= len(old.bytes)
		p.left_out += 1
		captured_free(&old)
	}
}

// Copies it.
packets_status :: proc(p: ^Packets, status: Capture_Status) {
	context.allocator = p.allocator
	wire_free(&p.status)
	p.status = status
	p.status.network, p.status.problem = strings.clone(status.network), strings.clone(status.problem)
	if status.problem != "" do text_set(&p.problem, status.problem)
}

// For a recording in this process. The list has to outlive it.
packets_outlet :: proc(p: ^Packets) -> Capture_Outlet {
	return {data = p, gives = inbox_give, tells = inbox_tell}
}

@(private = "file")
INBOX_BYTES_MAX :: PACKETS_BYTES_MAX / 4

@(private = "file")
inbox_give :: proc(data: rawptr, packets: []Captured) {
	p := (^Packets)(data)
	context.allocator = p.allocator
	copies := make([]Captured, len(packets), context.temp_allocator)
	for c, i in packets do copies[i] = captured_clone(c)
	{
		sync.guard(&p.inbox.mutex)
		for &c in copies {
			if len(p.inbox.packets) < PACKETS_MAX && p.inbox.bytes + len(c.bytes) <= INBOX_BYTES_MAX {
				append(&p.inbox.packets, c)
				p.inbox.bytes += len(c.bytes)
				c = {}
			} else do p.inbox.left_out += 1
		}
	}
	for &c in copies do captured_free(&c)
	packets_knock(p)
}

@(private = "file")
inbox_tell :: proc(data: rawptr, status: Capture_Status) {
	p := (^Packets)(data)
	context.allocator = p.allocator
	copy := status
	copy.network, copy.problem = strings.clone(status.network), strings.clone(status.problem)
	{
		sync.guard(&p.inbox.mutex)
		copy, p.inbox.status = p.inbox.status, copy
		p.inbox.has_status = true
	}
	wire_free(&copy)
	packets_knock(p)
}

@(private = "file")
packets_knock :: proc(p: ^Packets) {
	if p.wake_kind == 0 do return
	event := sdl.Event{type = sdl.EventType(p.wake_kind)}
	_ = sdl.PushEvent(&event)
}

@(private = "file")
inbox_empty :: proc(p: ^Packets) {
	batch: [dynamic]Captured
	status: Capture_Status
	has_status: bool
	{
		sync.guard(&p.inbox.mutex)
		batch, p.inbox.packets, p.inbox.bytes = p.inbox.packets, nil, 0
		p.left_out += p.inbox.left_out
		p.inbox.left_out = 0
		if p.inbox.has_status {
			status, has_status = p.inbox.status, true
			p.inbox.status, p.inbox.has_status = {}, false
		}
	}
	for c in batch do packets_take(p, c)
	delete(batch)
	if has_status do packets_status(p, status)
	wire_free(&status)
}

// ── Working ──

// Once per frame. Goes on with everything that waits, for as long as `budget`, and says whether there is more to do. Then the
// next frame should come soon.
packets_work :: proc(p: ^Packets, budget := PACKETS_BUDGET) -> (is_busy: bool) {
	context.allocator = p.allocator
	start := time.tick_now()
	inbox_empty(p)
	#reverse for job, i in p.jobs do if sync.atomic_load(&job.is_done) {
		ordered_remove(&p.jobs, i)
		job_end(p, job)
	}
	for {
		// Few of the expensive thing and many of the cheap one, so that both go on, whichever there is more of.
		for _ in 0 ..< min(4, queue.len(p.waiting)) do packets_unpack(p, queue.pop_front(&p.waiting))
		for _ in 0 ..< 64 {
			if p.judged >= p.last_number do break
			packets_judge(p)
		}
		is_busy = queue.len(p.waiting) > 0 || p.judged < p.last_number
		if !is_busy || time.tick_since(start) >= budget do break
	}
	if p.counts_are_old && (!is_busy && p.counts.packets == 0 || time.tick_since(p.counted_at) >= COUNTS_PAUSE) do counts_make(p)
	return is_busy || p.counts_are_old
}

// How many packets were taken apart and asked, and how many there are to do that with. Both are the same when all is done.
packets_progress :: proc(p: ^Packets) -> (done, total: int) {
	rows := queue.len(p.rows)
	left := int(p.last_number - p.judged)
	return rows - left, rows + queue.len(p.waiting)
}

@(private = "file")
packets_unpack :: proc(p: ^Packets, c: Captured) {
	p.waiting_bytes -= len(c.bytes)
	row := new(Packet_Row)
	row.packet, row.uses = c, 1
	p.last_number += 1
	row.number = p.last_number
	if p.first_at == 0 do p.first_at = row.at
	row.since = max(0, row.at - p.first_at)
	row.layers = packet_take_apart(row.bytes, row.link)
	row.summary = packet_summary(&row.layers, &row.packet)

	// All its short texts in one piece, because there are so many rows.
	s := &row.summary
	texts := [?]^string{&s.from, &s.to, &s.kind, &s.info, &s.program, &row.program, &row.network}
	size := 0
	for t in texts do size += len(t^)
	row.text = make([]u8, size)
	at := 0
	for t in texts {
		n := copy(row.text[at:], t^)
		t^ = string(row.text[at:][:n])
		at += n
	}
	delete(c.program)
	delete(c.network)

	if s.program != "" do p.has_programs = true
	p.bytes += len(row.bytes)
	queue.push_back(&p.rows, row)
	for queue.len(p.rows) > PACKETS_MAX || p.bytes > PACKETS_BYTES_MAX && queue.len(p.rows) > 1 do packets_drop_oldest(p)
}

@(private = "file")
packets_drop_oldest :: proc(p: ^Packets) {
	row := queue.pop_front(&p.rows)
	p.bytes -= len(row.bytes)
	p.judged = max(p.judged, row.number)
	if queue.len(p.shown) > 0 && queue.front(&p.shown) == row.number {
		queue.pop_front(&p.shown)
		counts_add(p, row, -1)
	}
	row_release(row)
}

@(private = "file")
packets_judge :: proc(p: ^Packets) {
	p.judged += 1
	row := packets_row(p, p.judged)
	if row == nil || !kind_matches(p.kind, &row.layers) || !packet_filter_matches(&p.filter, row) do return
	queue.push_back(&p.shown, row.number)
	counts_add(p, row, 1)
}

@(private = "file")
kind_matches :: proc(kind: Packet_Kind, l: ^Packet_Layers) -> bool {
	ok := true
	switch kind {
	case .Every:
	case .With_Data: if w, is_wifi := l.wifi.?; is_wifi do ok = w.type == .Data
	case .Tcp: _, ok = l.transport.(Tcp_Layer)
	case .Udp: _, ok = l.transport.(Udp_Layer)
	case .Http: ok = l.is_web
	case .Tls: ok = l.hello != nil
	case .Dns: ok = l.lookup != nil
	case .Arp: _, ok = l.network.(Arp_Layer)
	case .Icmp: _, ok = l.transport.(Icmp_Layer)
	case .Wifi: ok = l.wifi != nil
	case .Damaged: ok = packet_is_damaged(l)
	}
	return ok
}

// ── The list ──

packets_count :: proc(p: ^Packets) -> int { return queue.len(p.rows) }
packets_visible_count :: proc(p: ^Packets) -> int { return queue.len(p.shown) }

// Until the next `packets_work`, `packets_clear` or change of the filter.
packets_visible_row :: proc(p: ^Packets, index: int) -> ^Packet_Row {
	if index < 0 || index >= queue.len(p.shown) do return nil
	return packets_row(p, queue.get(&p.shown, index))
}

// nil when it has left the list.
packets_row :: proc(p: ^Packets, number: u64) -> ^Packet_Row {
	if queue.len(p.rows) == 0 do return nil
	first := queue.front(&p.rows).number
	if number < first || number > p.last_number do return nil
	return queue.get(&p.rows, int(number - first))
}

// Where a packet is among those that are shown, or where it would be.
packets_visible_index :: proc(p: ^Packets, number: u64) -> (index: int, is_shown: bool) {
	low, high := 0, queue.len(p.shown)
	for low < high {
		middle := (low + high) / 2
		if queue.get(&p.shown, middle) < number do low = middle + 1
		else do high = middle
	}
	return low, low < queue.len(p.shown) && queue.get(&p.shown, low) == number
}

packets_pause :: proc(p: ^Packets, is_paused: bool) {
	p.is_paused = is_paused
	if is_paused do p.missed = 0
}

packets_kind_set :: proc(p: ^Packets, kind: Packet_Kind) {
	if p.kind == kind do return
	context.allocator = p.allocator
	p.kind = kind
	packets_ask_again(p)
}

// What is wrong with it is in `filter_problem`. Then every packet of the kind is shown.
packets_filter_set :: proc(p: ^Packets, text: string) {
	context.allocator = p.allocator
	filter, problem := packet_filter_compile(text)
	packet_filter_free(&p.filter)
	p.filter = filter
	text_set(&p.filter_problem, problem)
	packets_ask_again(p)
}

@(private = "file")
packets_ask_again :: proc(p: ^Packets) {
	queue.clear(&p.shown)
	counts_clear(p)
	p.judged = p.last_number - u64(queue.len(p.rows))
}

// ── One packet, and its conversation ──

// It stays selected when it leaves the list, until somebody selects another one, or nil.
packets_select :: proc(p: ^Packets, row: ^Packet_Row) {
	context.allocator = p.allocator
	if row != nil do row.uses += 1
	if p.selected != nil do row_release(p.selected)
	p.selected = row
}

// The next or the previous one that is shown (`step` 1 or -1), or further away.
packets_select_next :: proc(p: ^Packets, step: int) {
	count := queue.len(p.shown)
	if count == 0 do return
	index := step > 0 ? 0 : count - 1
	if p.selected != nil {
		at, is_shown := packets_visible_index(p, p.selected.number)
		index = at + (step > 0 && !is_shown ? step - 1 : step)
	}
	packets_select(p, packets_visible_row(p, clamp(index, 0, count - 1)))
}

// Every layer of the selected packet with its fields. Lives until the end of the frame. Its bytes are `selected.bytes`, line by
// line with `hex_row_count` and `hex_row`.
packets_sections :: proc(p: ^Packets) -> []Packet_Section {
	return p.selected == nil ? nil : packet_sections(&p.selected.layers, &p.selected.packet)
}

// Both sides of the conversation the selected packet belongs to, put back together, nil when it belongs to none. It is
// there until the next time, or until `packets_clear`. What came since then isn't in it.
packets_follow :: proc(p: ^Packets) -> ^Conversation {
	context.allocator = p.allocator
	conversation_free(p.conversation)
	p.conversation = nil
	if p.selected == nil do return nil
	rows := make([dynamic]^Packet_Row, 0, queue.len(p.rows) + 1, context.temp_allocator)
	// It may have left the list, and still began there.
	if packets_row(p, p.selected.number) == nil do append(&rows, p.selected)
	for i in 0 ..< queue.len(p.rows) do append(&rows, queue.get(&p.rows, i))
	p.conversation = conversation_make(p.selected, rows[:])
	return p.conversation
}

// ── Counting ──

@(private = "file")
counts_add :: proc(p: ^Packets, row: ^Packet_Row, step: int) {
	change :: proc(sums: ^Sums, name: string, step, bytes: int) {
		if name == "" do return
		sum, is_there := &sums[name]
		if !is_there {
			sums[strings.clone(name)] = {step, bytes}
			return
		}
		sum^ += {step, bytes}
		if sum[0] > 0 do return
		owned, _ := delete_key(sums, name)
		delete(owned)
	}
	bytes := step * row.size
	p.total += {step, bytes}
	change(&p.kinds, row.summary.kind, step, bytes)
	change(&p.destinations, row.summary.to, step, bytes)
	change(&p.programs, row.summary.program, step, bytes)
	p.counts_are_old = true
}

@(private = "file")
counts_clear :: proc(p: ^Packets) {
	for sums in ([]^Sums{&p.kinds, &p.destinations, &p.programs}) {
		for name in sums do delete(name)
		clear(sums)
	}
	p.total, p.counts_are_old = {}, true
}

@(private = "file")
counts_make :: proc(p: ^Packets) {
	wire_free(&p.counts)
	p.counts.packets, p.counts.bytes = p.total[0], p.total[1]
	by_packets :: proc(a, b: Packet_Sum) -> bool {
		if a.packets != b.packets do return a.packets > b.packets
		return a.bytes != b.bytes ? a.bytes > b.bytes : a.name < b.name
	}
	by_bytes :: proc(a, b: Packet_Sum) -> bool { return a.bytes != b.bytes ? a.bytes > b.bytes : a.name < b.name }
	// Only the first ones are sorted, because somebody who scans a network makes a destination of every packet.
	best :: proc(p: ^Packets, sums: Sums, most: int, before: proc(a, b: Packet_Sum) -> bool) -> []Packet_Sum {
		list := make([dynamic]Packet_Sum, 0, min(most, len(sums)))
		for name, sum in sums {
			new := Packet_Sum{name, sum[0], sum[1], f64(sum[0]) / f64(max(1, p.total[0]))}
			if len(list) == most {
				if !before(new, list[most - 1]) do continue
				pop(&list)
			}
			at := len(list)
			for at > 0 && before(new, list[at - 1]) do at -= 1
			inject_at(&list, at, new)
		}
		for &sum in list do sum.name = strings.clone(sum.name)
		shrink(&list)
		return list[:]
	}
	p.counts.kinds = best(p, p.kinds, 64, by_packets)
	p.counts.destinations = best(p, p.destinations, TOP, by_bytes)
	p.counts.programs = best(p, p.programs, TOP, by_bytes)
	p.counts_are_old, p.counted_at = false, time.tick_now()
}

// ── The next recording ──

packets_network_set :: proc(p: ^Packets, name: string) {
	context.allocator = p.allocator
	text_set(&p.network, name)
	for n in p.networks do if n.name == name && !n.can_monitor do p.is_monitor = false
	packets_recording_filter_set(p, p.recording_filter)
}

packets_monitor_set :: proc(p: ^Packets, is_monitor: bool, channel := 0) {
	context.allocator = p.allocator
	p.is_monitor, p.channel = is_monitor, channel
	packets_recording_filter_set(p, p.recording_filter)
}

// What is wrong with it is in `recording_problem`, as a whole sentence.
packets_recording_filter_set :: proc(p: ^Packets, text: string) {
	context.allocator = p.allocator
	// `text` may be the filter it already has, and that one is gone after this.
	text_set(&p.recording_filter, text)
	problem := capture_filter_problem(p.recording_filter, p.is_monitor)
	text_set(&p.recording_problem, problem == "" ? "" : fmt.tprintf("Ice can’t record with this filter: %s", problem))
}

// For `capture_start`, or for the service. The texts belong to `p`.
packets_config :: proc(p: ^Packets) -> Capture_Config {
	return {network = p.network, filter = p.recording_filter, is_monitor = p.is_monitor, channel = p.channel, is_promiscuous = p.is_promiscuous, bytes_max = CAPTURE_BYTES_MAX}
}

// ── Files, and what else takes a while ──

@(private = "file")
Packets_Job :: struct {
	kind:        enum u8 { Open, Save, Networks },
	thread:      ^thread.Thread,
	packets:     ^Packets, // only for its allocator, and to knock
	path:        string, // owned
	rows:        []^Packet_Row, // for Save. They are held with `uses`
	file:        Packet_File, // from Open
	networks:    []Capture_Network, // from Networks
	problem:     string, // owned
	is_unwanted: bool, // these two are atomic
	is_done:     bool,
}

// Opening replaces the list, once the file was read. A recording should be stopped before. When it doesn't work, `problem` says so
// and the list stays.
packets_open_file :: proc(p: ^Packets, path: string) {
	for job in p.jobs do if job.kind == .Open do sync.atomic_store(&job.is_unwanted, true)
	job_start(p, {kind = .Open, path = strings.clone(path, p.allocator)})
}

// The list, or only what is shown, as a .pcap or .pcapng file, whichever the name says.
packets_save_file :: proc(p: ^Packets, path: string, only_visible: bool) {
	rows := make([]^Packet_Row, only_visible ? queue.len(p.shown) : queue.len(p.rows), p.allocator)
	for &row, i in rows {
		row = only_visible ? packets_visible_row(p, i) : queue.get(&p.rows, i)
		row.uses += 1
	}
	job_start(p, {kind = .Save, path = strings.clone(path, p.allocator), rows = rows})
}

// Looks which networks there are. They come and go, with every VPN and every cable.
packets_networks_look :: proc(p: ^Packets) { job_start(p, {kind = .Networks}) }

// A file is being opened or saved.
packets_file_is_busy :: proc(p: ^Packets) -> bool {
	for job in p.jobs do if job.kind != .Networks && !sync.atomic_load(&job.is_unwanted) do return true
	return false
}

@(private = "file")
job_start :: proc(p: ^Packets, job: Packets_Job) {
	context.allocator = p.allocator
	job := new_clone(job)
	job.packets = p
	append(&p.jobs, job)
	job.thread = thread.create_and_start_with_poly_data(job, proc(job: ^Packets_Job) {
		context.allocator = job.packets.allocator
		problem: string
		switch job.kind {
		case .Open: job.file, problem = packet_file_open(job.path, PACKETS_MAX, PACKETS_BYTES_MAX, &job.is_unwanted)
		case .Save: problem = packet_file_save(job.path, job.rows)
		case .Networks: job.networks = capture_networks(context.allocator)
		}
		job.problem = strings.clone(problem)
		sync.atomic_store(&job.is_done, true)
		packets_knock(job.packets)
	})
}

// Waits for it, and takes what came of it.
@(private = "file")
job_end :: proc(p: ^Packets, job: ^Packets_Job) {
	thread.join(job.thread)
	thread.destroy(job.thread)
	if !job.is_unwanted do switch job.kind {
	case .Open: packets_opened(p, job)
	case .Save: text_set(&p.problem, job.problem == "" ? "" : fmt.tprintf("The recording couldn’t be saved. %s", job.problem))
	case .Networks: p.networks, job.networks = job.networks, p.networks
	}
	for row in job.rows do row_release(row)
	delete(job.rows)
	packet_file_free(&job.file)
	wire_free(&job.networks)
	delete(job.path)
	delete(job.problem)
	free(job)
}

@(private = "file")
packets_opened :: proc(p: ^Packets, job: ^Packets_Job) {
	if job.problem != "" {
		text_set(&p.problem, fmt.tprintf("%s couldn’t be opened. %s", visible(file_name(job.path), NAME_MAX), job.problem))
		return
	}
	packets_clear(p)
	p.is_paused = false
	p.last_number, p.judged = u64(job.file.skipped), u64(job.file.skipped)
	p.first_at = job.file.first
	if len(job.file.packets) > 0 do p.status.link = job.file.packets[0].link
	for c in job.file.packets do packets_take(p, c)
	delete(job.file.packets)
	job.file = {}
}
