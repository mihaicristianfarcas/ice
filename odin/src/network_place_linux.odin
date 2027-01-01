package ice

import "core:os"
import "core:strings"
import "core:sys/linux"

// The network this computer is on, from the kernel's tables: the way to everywhere that isn't a tunnel, and the router on
// it. On a network with only IPv6 the router stays unknown, and then a Wi-Fi network is known by its name alone.

// Quick, and it causes no traffic. The texts live in the temp allocator. Any thread may call it.
network_place :: proc() -> (place: Network_Place) {
	routes, err := os.read_entire_file("/proc/net/route", context.temp_allocator)
	if err != nil do return
	tunnels := make([dynamic]string, context.temp_allocator)
	names, _ := os.read_all_directory_by_path("/sys/class/net", context.temp_allocator)
	for n in names do if interface_is_vpn(n.name) do append(&tunnels, n.name)
	name, router, ok := route_default(string(routes), tunnels[:])
	if !ok do return
	folder := strings.concatenate({"/sys/class/net/", name}, context.temp_allocator)
	if !os.exists(strings.concatenate({folder, "/wireless"}, context.temp_allocator)) && !os.exists(strings.concatenate({folder, "/phy80211"}, context.temp_allocator)) do return {kind = .Cable}
	neighbors, _ := os.read_entire_file("/proc/net/arp", context.temp_allocator)
	address := address_text(router)
	return {.Wifi, wifi_name(name), network_signature("IPv4", address, arp_find(string(neighbors), address, name))}
}

// The old way of asking, which nearly every driver still answers and which needs no library.
@(private = "file")
wifi_name :: proc(interface: string) -> string {
	SIOCGIWESSID :: 0x8b1b
	Question :: struct { interface: [16]u8, text: rawptr, length, flags: u16, rest: u32 }
	#assert(size_of(Question) == 32)
	fd, err := linux.socket(.INET, .DGRAM, {.CLOEXEC}, {})
	if err != .NONE do return ""
	defer linux.close(fd)
	text: [33]u8
	q := Question{text = &text, length = 32}
	copy(q.interface[:15], interface)
	if int(linux.ioctl(fd, SIOCGIWESSID, uintptr(&q))) < 0 do return ""
	return visible(string(text[:min(int(q.length), 32)]), 64)
}
