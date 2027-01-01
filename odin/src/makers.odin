package ice

import "base:runtime"
import "core:compress/deflate"
import "core:fmt"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"

// Who made a network card, by the beginning of its address. The list is Wireshark's, as the Swift app ships it. Nothing is
// asked for over the network. It takes a moment to unpack, so `makers_prepare` does that ahead, on a thread of its own.

@(private = "file", rodata)
MAKERS := #load("../../IceKit/Sources/IceKit/Resources/manuf.gz")

@(private = "file")
Maker :: struct { short, long: string }

@(private = "file")
makers: struct { once: sync.Once, by_prefix: map[u64]Maker } // never changes once it is there

makers_prepare :: proc() {
	context.allocator = runtime.heap_allocator() // the thread cleans up after itself, whoever started it
	thread.create_and_start(makers_load, self_cleanup = true)
}

@(private = "file")
makers_load :: proc() {
	sync.once_do(&makers.once, proc() {
		// It stays until Ice ends, whoever asked first.
		context.allocator = runtime.heap_allocator()
		text: [dynamic]u8
		if deflate.inflate_gzip_from_bytes(&text, MAKERS) != nil { delete(text); return }
		makers.by_prefix = make(map[u64]Maker, 65_536)
		rest := string(text[:])
		for line in strings.split_lines_iterator(&rest) {
			if line == "" || line[0] == '#' do continue
			row := line
			prefix, _ := strings.split_iterator(&row, "\t")
			short, _ := strings.split_iterator(&row, "\t")
			key, ok := prefix_key(strings.trim_space(prefix))
			short = strings.trim_space(short)
			if !ok || short == "" do continue
			long := strings.trim_space(row)
			makers.by_prefix[key] = {short, long != "" ? long : short}
		}
	})
}

// "00:50:C2" or "00:50:C2:AF:10/36". The number of bits is a part of the key.
@(private = "file")
prefix_key :: proc(text: string) -> (key: u64, ok: bool) {
	digits := text
	bits := -1
	if at := strings.index_byte(text, '/'); at >= 0 {
		digits = text[:at]
		bits = strconv.parse_int(text[at + 1:], 10) or_return
	}
	value: u64
	count := 0
	for part in strings.split_iterator(&digits, ":") {
		if count == 6 do return
		n := strconv.parse_u64(part, 16) or_return
		if n > 255 do return
		value |= n << uint(40 - 8 * count)
		count += 1
	}
	if bits < 0 do bits = 8 * count
	if bits < 8 || bits > 48 do return
	return maker_key(value, bits), true
}

@(private = "file")
maker_key :: proc(address: u64, bits: int) -> u64 { return address >> uint(48 - bits) << uint(48 - bits) | u64(bits) << 48 }

mac_text :: proc(m: Mac) -> string {
	return fmt.tprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// The short name fits into a line, the long one is what the maker is registered as.
maker_of :: proc(m: Mac) -> (short, long: string) {
	if m == {0xff, 0xff, 0xff, 0xff, 0xff, 0xff} do return "Broadcast", "Broadcast"
	if m[0] & 1 != 0 do return "Multicast", "Multicast"
	makers_load()
	value: u64
	for b in m do value = value << 8 | u64(b)
	for bits in ([3]int{36, 28, 24}) do if found, ok := makers.by_prefix[maker_key(value, bits)]; ok do return found.short, found.long
	if m[0] & 2 != 0 do return "Randomized", "Locally administered (randomized)"
	return "Unknown", "Unknown"
}

mac_words :: proc(m: Mac) -> string {
	short, _ := maker_of(m)
	return fmt.tprintf("%s (%s)", mac_text(m), short)
}
