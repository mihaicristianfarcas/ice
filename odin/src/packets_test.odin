package ice

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

@(private = "file")
settle :: proc(p: ^Packets) {
	start := time.tick_now()
	for time.tick_since(start) < 10 * time.Second {
		if !packets_work(p) && len(p.jobs) == 0 do return
		// A file is on its way, and in the tests nobody knocks. Or only the counts are old, and those wait for a moment.
		if len(p.jobs) > 0 || p.judged >= p.last_number do time.sleep(time.Millisecond)
	}
}

@(private = "file")
captured :: proc(bytes: []u8, at: Moment, program := "") -> Captured {
	return {at = at, size = len(bytes), link = LINK_ETHERNET, bytes = bytes, program = program, pid = program == "" ? 0 : 7}
}

@(private = "file")
some :: proc(count: int, offset := 0) -> []Captured {
	me, there := [4]u8{10, 0, 0, 1}, [4]u8{203, 0, 113, 1}
	list := make([]Captured, count, context.temp_allocator)
	for &c, i in list {
		n := i + offset
		there[3] = u8(n % 200)
		bytes := n % 3 == 0 ? test_udp(me, there, 50_000, 53, {1, 2, 3}) : test_tcp(me, there, u16(40_000 + n % 100), 443, u32(n), TCP_ACK, "hello")
		c = captured(bytes, f64(100 + n), n % 3 == 0 ? "" : "curl")
	}
	return list
}

@(test)
what_comes_in_is_numbered_described_and_counted :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	packets_give(p, some(30))
	settle(p)
	testing.expect(t, packets_count(p) == 30 && packets_visible_count(p) == 30 && p.has_programs)
	last := packets_visible_row(p, 29)
	testing.expect(t, last.number == 30 && last.since == 29 && last.summary.program == "curl (7)" && last.program == "curl")
	testing.expect(t, packets_visible_row(p, 30) == nil && packets_visible_row(p, -1) == nil && packets_row(p, 31) == nil && packets_row(p, 0) == nil)
	counts := p.counts
	bytes := 0
	for c in some(30) do bytes += c.size
	testing.expect(t, counts.packets == 30 && counts.bytes == bytes && len(counts.kinds) == 2 && len(counts.programs) == 1 && len(counts.destinations) == 10)
	testing.expect(t, counts.kinds[0].name == "TCP" && counts.kinds[0].packets == 20 && abs(counts.kinds[0].share - 2.0 / 3) < 0.001)
	testing.expect_value(t, counts.programs[0].name, "curl (7)")
	done, total := packets_progress(p)
	testing.expect(t, done == 30 && total == 30)
	packets_clear(p)
	testing.expect(t, packets_count(p) == 0 && p.counts.packets == 0 && len(p.counts.kinds) == 0)
}

@(test)
only_what_was_asked_for_is_shown_and_counted :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	packets_give(p, some(30))
	settle(p)
	packets_filter_set(p, "udp")
	settle(p)
	testing.expect(t, packets_visible_count(p) == 10 && p.filter_problem == "")
	testing.expect_value(t, packets_visible_row(p, 1).number, 4)
	time.sleep(COUNTS_WAIT)
	settle(p)
	testing.expect(t, p.counts.packets == 10 && len(p.counts.kinds) == 1 && len(p.counts.programs) == 0)
	packets_give(p, some(6)) // what is new is asked too
	settle(p)
	testing.expect_value(t, packets_visible_count(p), 12)
	packets_kind_set(p, .Tcp)
	settle(p)
	testing.expect_value(t, packets_visible_count(p), 0)
	// A question that is only half there hides nothing.
	packets_filter_set(p, "tcp.port ==")
	settle(p)
	testing.expect_value(t, p.filter_problem, "Missing value after operator for 'tcp.port'")
	testing.expect_value(t, packets_visible_count(p), 24)
}
@(private = "file")
COUNTS_WAIT :: 260 * time.Millisecond

@(test)
the_oldest_leave_when_there_are_too_many :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	packets_filter_set(p, "udp")
	packets_give(p, some(10))
	settle(p)
	packets_select(p, packets_visible_row(p, 0))
	first := p.selected
	for i in 0 ..< 11 {
		packets_give(p, some(5_000, 10 + i * 5_000))
		free_all(context.temp_allocator)
		settle(p)
	}
	testing.expect_value(t, packets_count(p), PACKETS_MAX)
	oldest := packets_row(p, 5_011)
	testing.expect(t, oldest != nil && packets_row(p, 5_010) == nil)
	want, bytes := 0, 0
	for i in 0 ..< PACKETS_MAX do if row := packets_row(p, 5_011 + u64(i)); row.summary.kind == "UDP" do want, bytes = want + 1, bytes + row.size
	testing.expect_value(t, packets_visible_count(p), want)
	testing.expect(t, p.total == {want, bytes}) // what left isn't counted any more
	testing.expect(t, packets_visible_row(p, 0).number >= 5_011)
	// Whoever still looks at an old one can.
	testing.expect(t, p.selected == first && first.number == 1 && len(packets_sections(p)) > 2)
	packets_select_next(p, 1)
	testing.expect(t, p.selected == packets_visible_row(p, 0))
	packets_select_next(p, 1)
	testing.expect(t, p.selected == packets_visible_row(p, 1))
	packets_select_next(p, -5)
	testing.expect(t, p.selected == packets_visible_row(p, 0))
}

// Fifty thousand packets, taken apart and asked, never hold up a frame. The machine has other work and takes a thread its
// time away now and then, so it is about the usual frame.
@(test)
a_question_for_all_packets_takes_small_steps_and_says_how_far_it_is :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	packets_give(p, some(PACKETS_MAX))
	free_all(context.temp_allocator)
	run :: proc(t: ^testing.T, p: ^Packets, what: string) -> (total: time.Duration) {
		before := -1
		frames := make([dynamic]time.Duration)
		defer delete(frames)
		for {
			began := time.tick_now()
			is_busy := packets_work(p, 4 * time.Millisecond)
			took := time.tick_since(began)
			free_all(context.temp_allocator)
			append(&frames, took)
			total += took
			done, all := packets_progress(p)
			testing.expect(t, done > before || done == all)
			testing.expect_value(t, all, PACKETS_MAX)
			before = done
			if !is_busy do break
			if done == all do time.sleep(time.Millisecond)
		}
		slice.sort(frames[:])
		middle := frames[len(frames) / 2]
		testing.expectf(t, middle < 8 * time.Millisecond, "%s: a frame was held up for %v", what, middle)
		return
	}
	unpacking := run(t, p, "taking apart")
	packets_filter_set(p, "tcp.port == 443 and proc.name contains cur and not info contains nothing")
	asking := run(t, p, "asking")
	testing.expect_value(t, packets_visible_count(p), 33_333)
	when #config(ICE_TEST_TIMES, false) do fmt.eprintfln("taking apart %v, asking %v, a row is %d bytes", unpacking, asking, size_of(Packet_Row))
	else { _ = unpacking; _ = asking; _ = fmt.eprintfln }
}

@(test)
while_it_is_paused_packets_are_only_counted :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	packets_give(p, some(5))
	settle(p)
	packets_pause(p, true)
	packets_give(p, some(7))
	settle(p)
	testing.expect(t, packets_count(p) == 5 && p.missed == 7)
	packets_pause(p, false)
	packets_give(p, some(1))
	settle(p)
	testing.expect_value(t, packets_count(p), 6)
}

@(test)
a_recording_is_saved_and_opened_again :: proc(t: ^testing.T) {
	folder, err := os.make_directory_temp("", "ice-packets", context.allocator)
	testing.expect(t, err == nil)
	defer { os.remove_all(folder); delete(folder) }
	p := packets_make(0)
	defer packets_free(p)
	list := some(30)
	packets_give(p, list)
	settle(p)
	packets_filter_set(p, "udp")
	settle(p)
	for name in ([]string{"all.pcap", "all.pcapng"}) {
		path := strings.concatenate({folder, "/", name}, context.temp_allocator)
		packets_filter_set(p, "udp")
		settle(p)
		packets_save_file(p, path, false)
		testing.expect(t, packets_file_is_busy(p))
		settle(p)
		testing.expect_value(t, p.problem, "")
		packets_open_file(p, path)
		settle(p)
		testing.expect(t, packets_count(p) == 30 && packets_visible_count(p) == 10 && p.status.link == LINK_ETHERNET)
		for i in 0 ..< 30 {
			row := packets_row(p, u64(i + 1))
			testing.expect(t, row != nil && slice.equal(row.bytes, list[i].bytes) && abs(row.at - list[i].at) < 0.001)
		}
	}
	path := strings.concatenate({folder, "/some.pcap"}, context.temp_allocator)
	packets_save_file(p, path, true)
	settle(p)
	packets_filter_set(p, "")
	packets_open_file(p, path)
	settle(p)
	testing.expect_value(t, packets_count(p), 10)

	// What can't be opened leaves the list as it is.
	wrong := strings.concatenate({folder, "/letter.txt"}, context.temp_allocator)
	_ = os.write_entire_file(wrong, "Dear reader")
	packets_open_file(p, wrong)
	settle(p)
	testing.expect_value(t, p.problem, "letter.txt couldn’t be opened. It isn’t a .pcap file.")
	testing.expect_value(t, packets_count(p), 10)
	packets_clear(p)
	packets_save_file(p, path, false)
	settle(p)
	testing.expect_value(t, p.problem, "The recording couldn’t be saved. There are no packets to save.")
	packets_save_file(p, path, false) // the list may go away meanwhile
}

@(test)
the_conversation_of_a_packet_can_be_followed :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	me, there := [4]u8{10, 0, 0, 1}, [4]u8{203, 0, 113, 1}
	packets_give(p, {
		captured(test_tcp(me, there, 40_000, 80, 1, TCP_ACK, "question"), 1),
		captured(test_tcp(me, there, 40_001, 80, 1, TCP_ACK, "another"), 2),
		captured(test_tcp(there, me, 80, 40_000, 9, TCP_ACK, "answer"), 3),
	})
	settle(p)
	testing.expect(t, packets_follow(p) == nil)
	packets_select_next(p, 1)
	c := packets_follow(p)
	testing.expect(t, c != nil && len(c.turns) == 2 && string(c.turns[1].bytes[:]) == "answer")
}

@(test)
a_recording_in_this_process_fills_the_list :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	card := Test_Card{left = 1_000}
	c := capture_begin(test_card(&card), "test0", 6, false, packets_outlet(p))
	for _ in 0 ..< 1_000 {
		if sync.atomic_load(&card.left) == 0 do break
		packets_work(p)
		time.sleep(2 * time.Millisecond)
	}
	capture_stop(c)
	settle(p)
	testing.expect(t, packets_count(p) == 1_000 && p.status.seen == 1_000 && !p.status.is_running && p.status.network == "test0")
}

@(test)
the_next_recording_is_what_the_reader_chose :: proc(t: ^testing.T) {
	p := packets_make(0)
	defer packets_free(p)
	settle(p)
	packets_recording_filter_set(p, "tcp port 443")
	packets_network_set(p, "test0")
	testing.expect_value(t, p.recording_problem, "")
	packets_monitor_set(p, true, 6)
	config := packets_config(p)
	testing.expect(t, config.filter == "tcp port 443" && config.network == "test0" && config.is_monitor && config.channel == 6)
	packets_recording_filter_set(p, "host example.com")
	testing.expect(t, strings.has_prefix(p.recording_problem, "Ice can’t record with this filter: Write an address"))
	packets_status(p, {problem = "Capture error: gone"})
	testing.expect_value(t, p.problem, "Capture error: gone")
}
