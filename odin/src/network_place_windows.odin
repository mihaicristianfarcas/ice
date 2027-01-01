package ice

import "core:dynlib"
import "core:fmt"
import "core:strings"
import win "core:sys/windows"

// The network this computer is on: the adapter with a router that Windows prefers and that isn't a VPN.

foreign import iphlpapi "system:iphlpapi.lib"

@(default_calling_convention = "system", private = "file")
foreign iphlpapi {
	GetIpNetEntry2 :: proc(row: ^Neighbor) -> u32 ---
}

@(private = "file")
Neighbor :: struct {
	address:       [28]u8, // a sockaddr of either kind
	interface:     u32,
	luid:          u64,
	hardware:      [32]u8,
	length, state: u32,
	flags:         u8,
	reached:       u32,
}
#assert(size_of(Neighbor) == 88)

// Quick, and it causes no traffic. The texts live in the temp allocator. Any thread may call it.
network_place :: proc() -> (place: Network_Place) {
	size: u32 = 32 * 1024
	for _ in 0 ..< 4 { // it can grow between two calls
		buffer := make([]u8, int(size), context.temp_allocator)
		first := cast(^win.IP_Adapter_Addresses)raw_data(buffer)
		result := win.GetAdaptersAddresses(.Unspecified, {.Skip_Anycast, .Skip_Multicast, .Skip_DNS_Server, .Include_Gateways}, nil, first, &size)
		if result == 111 do continue // ERROR_BUFFER_OVERFLOW: `size` says how much it takes
		if result != 0 do return
		best: ^win.IP_Adapter_Addresses
		for a := first; a != nil; a = a.Next {
			about, _ := win.wstring_to_utf8(cstring16(a.Description), -1, context.temp_allocator)
			if a.OperStatus != .Up || a.FirstGatewayAddress == nil || adapter_is_vpn(u32(a.IfType), about) do continue
			if best == nil || a.Ipv4Metric < best.Ipv4Metric do best = a
		}
		if best == nil do return
		WIFI :: 71
		if u32(best.IfType) != WIFI do return {kind = .Cable}
		place.kind = .Wifi
		place.name = wifi_name(string(best.AdapterName))
		for g := best.FirstGatewayAddress; g != nil && place.signature == ""; g = g.Next {
			router, ok := address_of_socket(g.Address.lpSockaddr)
			if !ok do continue
			row := Neighbor{luid = transmute(u64)best.Luid}
			copy(row.address[:], ([^]u8)(g.Address.lpSockaddr)[:min(28, int(g.Address.iSockaddrLength))])
			if GetIpNetEntry2(&row) != 0 || row.length != 6 do continue
			h := row.hardware
			place.signature = network_signature(router.is_v6 ? "IPv6" : "IPv4", address_text(router), fmt.tprintf("%02x:%02x:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3], h[4], h[5]))
		}
		return
	}
	return
}

// Windows Server has no Wi-Fi library, and newer versions only tell programs that may know where the computer is.
@(private = "file")
Wlan :: struct {
	__handle:           dynlib.Library,
	WlanOpenHandle:     proc "system" (version: u32, reserved: rawptr, agreed: ^u32, handle: ^win.HANDLE) -> u32,
	WlanCloseHandle:    proc "system" (handle: win.HANDLE, reserved: rawptr) -> u32,
	WlanQueryInterface: proc "system" (handle: win.HANDLE, interface: ^win.GUID, question: u32, reserved: rawptr, size: ^u32, data: ^[^]u8, kind: rawptr) -> u32,
	WlanFreeMemory:     proc "system" (data: rawptr),
}

@(private = "file")
wifi_name :: proc(adapter: string) -> string {
	wlan: Wlan
	count, ok := dynlib.initialize_symbols(&wlan, "wlanapi.dll")
	if !ok || count < 4 do return ""
	defer dynlib.unload_library(wlan.__handle)
	id: win.GUID
	if win.IIDFromString(win.utf8_to_wstring(adapter, context.temp_allocator), &id) != 0 do return ""
	version: u32
	handle: win.HANDLE
	if wlan.WlanOpenHandle(2, nil, &version, &handle) != 0 do return ""
	defer wlan.WlanCloseHandle(handle, nil)
	CURRENT_CONNECTION, NAME :: 7, 8 + 512 // after the state, the mode and the name of the profile
	size: u32
	data: [^]u8
	if wlan.WlanQueryInterface(handle, &id, CURRENT_CONNECTION, nil, &size, &data, nil) != 0 || data == nil do return ""
	defer wlan.WlanFreeMemory(data)
	if size < NAME + 4 + 32 do return ""
	length := min(int(data[NAME]), 32)
	return strings.clone(visible(string(data[NAME + 4:][:length]), 64), context.temp_allocator)
}
