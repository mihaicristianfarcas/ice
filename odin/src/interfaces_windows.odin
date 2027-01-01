package ice

import "core:strings"
import win "core:sys/windows"

ways_read :: proc(list: ^[dynamic]Way) {
	size: u32 = 32 * 1024
	for _ in 0 ..< 4 { // it can grow between two calls
		buffer := make([]u8, int(size), context.temp_allocator)
		first := cast(^win.IP_Adapter_Addresses)raw_data(buffer)
		result := win.GetAdaptersAddresses(.Unspecified, {.Skip_Anycast, .Skip_Multicast, .Skip_DNS_Server}, nil, first, &size)
		if result == 111 do continue // ERROR_BUFFER_OVERFLOW: `size` says how much it takes
		if result != 0 do return
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != .Up do continue
			name, _ := win.wstring_to_utf8(cstring16(a.FriendlyName), -1, context.temp_allocator)
			about, _ := win.wstring_to_utf8(cstring16(a.Description), -1, context.temp_allocator)
			is_vpn := adapter_is_vpn(u32(a.IfType), about)
			for u := a.FirstUnicastAddress; u != nil && len(list) < WAYS_MAX; u = u.Next {
				if address, ok := address_of_socket(u.Address.lpSockaddr); ok do append(list, Way{address, strings.clone(name), is_vpn})
			}
		}
		return
	}
}

address_of_socket :: proc(s: ^win.SOCKADDR) -> (a: Address, ok: bool) {
	if s == nil do return
	switch s.sa_family {
	case 2:
		b := transmute([4]u8)(cast(^win.sockaddr_in)s).sin_addr
		return address_v4(b[0], b[1], b[2], b[3]), true
	case 23: return address_v6(transmute([16]u8)(cast(^win.sockaddr_in6)s).sin6_addr), true
	}
	return
}

// Windows' own VPNs are ppp (23) or a tunnel (131). What others bring says so in its description, if at all.
adapter_is_vpn :: proc(kind: u32, about: string) -> bool {
	if kind == 23 || kind == 131 do return true
	lower := strings.to_lower(about, context.temp_allocator)
	for word in ([?]string{"tap-windows", "wintun", "wireguard", "openvpn", "tailscale", "vpn"}) do if strings.contains(lower, word) do return true
	return false
}
