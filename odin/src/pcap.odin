package ice

import "core:c"
import "core:dynlib"
import "core:strings"
import "core:sync"

// The system's library for listening to the network: libpcap, or Npcap on Windows. It is there or it isn't, so it is looked
// for when somebody first needs it, once, and stays loaded. `names.odin` and `capture.odin` both listen with it.

Pcap_Device :: struct { next: ^Pcap_Device, name, description: cstring, addresses: ^Pcap_Address, flags: u32 }
Pcap_Address :: struct { next: ^Pcap_Address, address, mask, broadcast, other_end: rawptr }
Pcap_Program :: struct { length: c.uint, instructions: rawptr }
// What the library writes is shorter on some systems and longer on others.
Pcap_Counts :: struct { received, dropped, dropped_by_card: u32, more: [8]u32 }

PCAP_LOOPBACK :: 1
PCAP_UP :: 2
PCAP_WIRELESS :: 8
PCAP_CONNECTION :: 0x30 // the two bits that say whether something is plugged in
PCAP_DISCONNECTED :: 0x20
PCAP_NO_MASK :: 0xffff_ffff

when ODIN_OS == .Windows {
	Pcap_Header :: struct { seconds, micros: i32, captured, length: u32 }
	@(private = "file")
	PCAP_FILES := []string{"C:\\Windows\\System32\\Npcap\\wpcap.dll"}
} else when ODIN_OS == .Darwin {
	Pcap_Header :: struct { seconds: i64, micros, _: i32, captured, length: u32 }
	@(private = "file")
	PCAP_FILES := []string{"/usr/lib/libpcap.A.dylib"}
} else {
	Pcap_Header :: struct { seconds, micros: i64, captured, length: u32 }
	@(private = "file")
	PCAP_FILES := []string{"libpcap.so.1", "libpcap.so.0.8", "libpcap.so"}
}

pcap_moment :: proc(h: ^Pcap_Header) -> Moment { return f64(h.seconds) + f64(h.micros) / 1e6 }

// The names of the fields are the names in the library, without the "pcap_" in front.
Pcap :: struct {
	findalldevs:        proc "c" (list: ^^Pcap_Device, error: [^]u8) -> c.int,
	freealldevs:        proc "c" (list: ^Pcap_Device),
	open_live:          proc "c" (device: cstring, length, promiscuous, wait: c.int, error: [^]u8) -> rawptr,
	open_dead:          proc "c" (link, length: c.int) -> rawptr,
	create:             proc "c" (device: cstring, error: [^]u8) -> rawptr,
	set_snaplen:        proc "c" (handle: rawptr, length: c.int) -> c.int,
	set_promisc:        proc "c" (handle: rawptr, is_on: c.int) -> c.int,
	set_timeout:        proc "c" (handle: rawptr, wait: c.int) -> c.int,
	set_buffer_size:    proc "c" (handle: rawptr, size: c.int) -> c.int,
	set_immediate_mode: proc "c" (handle: rawptr, is_on: c.int) -> c.int,
	can_set_rfmon:      proc "c" (handle: rawptr) -> c.int,
	set_rfmon:          proc "c" (handle: rawptr, is_on: c.int) -> c.int,
	activate:           proc "c" (handle: rawptr) -> c.int,
	compile:            proc "c" (handle: rawptr, program: ^Pcap_Program, text: cstring, optimize: c.int, mask: u32) -> c.int,
	setfilter:          proc "c" (handle: rawptr, program: ^Pcap_Program) -> c.int,
	freecode:           proc "c" (program: ^Pcap_Program),
	datalink:           proc "c" (handle: rawptr) -> c.int,
	set_datalink:       proc "c" (handle: rawptr, link: c.int) -> c.int,
	next_ex:            proc "c" (handle: rawptr, header: ^^Pcap_Header, data: ^[^]u8) -> c.int,
	stats:              proc "c" (handle: rawptr, counts: ^Pcap_Counts) -> c.int,
	geterr:             proc "c" (handle: rawptr) -> cstring,
	statustostr:        proc "c" (status: c.int) -> cstring,
	setnonblock:        proc "c" (handle: rawptr, is_on: c.int, error: [^]u8) -> c.int,
	close:              proc "c" (handle: rawptr),
	waits_on:           rawptr, // `pcap_get_selectable_fd`, or `pcap_getevent` on Windows
}

@(private = "file")
library: struct { once: sync.Once, pcap: Pcap, is_there: bool }

// nil when the system doesn't have it.
pcap_library :: proc() -> ^Pcap {
	sync.once_do(&library.once, proc() { library.pcap, library.is_there = pcap_load() })
	return library.is_there ? &library.pcap : nil
}

@(private = "file")
pcap_load :: proc() -> (p: Pcap, ok: bool) {
	// The one needs the other, and Windows doesn’t look for it beside the first. It takes what is loaded already.
	when ODIN_OS == .Windows do dynlib.load_library("C:\\Windows\\System32\\Npcap\\Packet.dll")
	files: for file in PCAP_FILES {
		loaded := dynlib.load_library(file) or_continue
		WAITS_ON :: "pcap_getevent" when ODIN_OS == .Windows else "pcap_get_selectable_fd"
		names := [?]struct { name: string, to: rawptr }{
			{"pcap_findalldevs", &p.findalldevs}, {"pcap_freealldevs", &p.freealldevs}, {"pcap_open_live", &p.open_live},
			{"pcap_open_dead", &p.open_dead}, {"pcap_create", &p.create}, {"pcap_set_snaplen", &p.set_snaplen},
			{"pcap_set_promisc", &p.set_promisc}, {"pcap_set_timeout", &p.set_timeout}, {"pcap_set_buffer_size", &p.set_buffer_size},
			{"pcap_set_immediate_mode", &p.set_immediate_mode}, {"pcap_can_set_rfmon", &p.can_set_rfmon}, {"pcap_set_rfmon", &p.set_rfmon},
			{"pcap_activate", &p.activate}, {"pcap_compile", &p.compile}, {"pcap_setfilter", &p.setfilter}, {"pcap_freecode", &p.freecode},
			{"pcap_datalink", &p.datalink}, {"pcap_set_datalink", &p.set_datalink}, {"pcap_next_ex", &p.next_ex}, {"pcap_stats", &p.stats},
			{"pcap_geterr", &p.geterr}, {"pcap_statustostr", &p.statustostr}, {"pcap_setnonblock", &p.setnonblock}, {"pcap_close", &p.close},
			{WAITS_ON, &p.waits_on},
		}
		for n in names {
			at, is_there := dynlib.symbol_address(loaded, n.name)
			if !is_there {
				dynlib.unload_library(loaded)
				continue files
			}
			(cast(^rawptr)n.to)^ = at
		}
		return p, true
	}
	return {}, false
}

// Installs a filter. `problem` is the library's own sentence, and lives as long as the call from outside.
pcap_filter :: proc(p: ^Pcap, handle: rawptr, filter: string) -> (problem: string) {
	program: Pcap_Program
	text := strings.clone_to_cstring(filter, context.temp_allocator)
	if p.compile(handle, &program, text, 1, PCAP_NO_MASK) != 0 do return strings.clone_from_cstring(p.geterr(handle), context.temp_allocator)
	defer p.freecode(&program)
	if p.setfilter(handle, &program) != 0 do return strings.clone_from_cstring(p.geterr(handle), context.temp_allocator)
	return ""
}
