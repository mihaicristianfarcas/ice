#+build darwin, linux
package ice

@(require) import "core:fmt"
@(require) import "core:os"
import "core:strings"
import "core:sys/posix"

when ODIN_OS == .Darwin do foreign import libc "system:System"
else do foreign import libc "system:c"

@(private = "file")
Interface :: struct {
	next:    ^Interface,
	name:    cstring,
	flags:   u32,
	address: ^posix.sockaddr,
	rest:    [3]rawptr,
}

@(default_calling_convention = "c", private = "file")
foreign libc {
	getifaddrs :: proc(list: ^^Interface) -> i32 ---
	freeifaddrs :: proc(list: ^Interface) ---
}

@(private = "file")
UP_AND_RUNNING :: 0x1 | 0x40

ways_read :: proc(list: ^[dynamic]Way) {
	first: ^Interface
	if getifaddrs(&first) != 0 do return
	defer freeifaddrs(first)
	for i := first; i != nil && len(list) < WAYS_MAX; i = i.next {
		if i.name == nil || i.address == nil || i.flags & UP_AND_RUNNING != UP_AND_RUNNING do continue
		a: Address
		#partial switch i.address.sa_family {
		case .INET: a = {bytes = {}}; copy(a.bytes[:4], (transmute(^[4]u8)&(cast(^posix.sockaddr_in)i.address).sin_addr)[:])
		case .INET6:
			bytes := (transmute(^[16]u8)&(cast(^posix.sockaddr_in6)i.address).sin6_addr)^
			// macOS writes the number of the interface into these two bytes of a link-local address.
			when ODIN_OS == .Darwin do if bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 do bytes[2], bytes[3] = 0, 0
			a = address_v6(bytes)
		case: continue
		}
		name := string(i.name)
		append(list, Way{a, strings.clone(name), interface_is_vpn(name)})
	}
}

interface_is_vpn :: proc(name: string) -> bool {
	when ODIN_OS == .Darwin do return is_tunnel_name(name)
	else {
		if is_tunnel_name(name) do return true
		// 65534: no hardware behind it, which is what tun and WireGuard say. 512: ppp.
		kind, err := os.read_entire_file(fmt.tprintf("/sys/class/net/%s/type", name), context.temp_allocator)
		if err != nil do return false
		k := strings.trim_space(string(kind))
		return k == "65534" || k == "512"
	}
}
