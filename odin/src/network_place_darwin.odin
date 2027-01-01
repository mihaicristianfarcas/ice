package ice

import "base:intrinsics"
import "core:strings"
import CF "core:sys/darwin/CoreFoundation"
import NS "core:sys/darwin/Foundation"

// The network this Mac is on. The router comes from the table in which macOS keeps its networks, which says it without
// permission. The name of a Wi-Fi network is only for apps that may know where the Mac is, and "" for all others.

foreign import configuration "system:SystemConfiguration.framework"
@(require)
foreign import wlan "system:CoreWLAN.framework"

@(default_calling_convention = "c", private = "file")
foreign configuration {
	SCDynamicStoreCreate :: proc(allocator: rawptr, name: CF.StringRef, called: rawptr, info: rawptr) -> rawptr ---
	SCDynamicStoreCopyKeyList :: proc(store: rawptr, pattern: CF.StringRef) -> CF.ArrayRef ---
	SCDynamicStoreCopyValue :: proc(store: rawptr, key: CF.StringRef) -> rawptr ---
}

@(private = "file", objc_class = "CWWiFiClient")
Wifi_Client :: struct { using _: intrinsics.objc_object }

// Quick, and it causes no traffic. The texts live in the temp allocator. Any thread may call it.
network_place :: proc() -> (place: Network_Place) {
	NS.scoped_autoreleasepool()
	title := cf_string("ice")
	defer CF.Release(CF.TypeRef(title))
	store := SCDynamicStoreCreate(nil, title, nil, nil)
	if store == nil do return
	defer CF.Release(CF.TypeRef(store))

	// The order that the reader gave the networks in System Settings.
	order: CF.ArrayRef
	setup := store_value(store, "Setup:/Network/Global/IPv4")
	defer if setup != nil do CF.Release(CF.TypeRef(setup))
	if setup != nil {
		key := cf_string("ServiceOrder")
		defer CF.Release(CF.TypeRef(key))
		if list := CF.DictionaryGetValue(setup, rawptr(key)); list != nil && CF.GetTypeID(CF.TypeRef(list)) == CF.ArrayGetTypeID() do order = CF.ArrayRef(list)
	}

	// A VPN can come first. What it runs over is the network to trust or not.
	name: string
	best := max(int)
	for family in ([?]string{"IPv4", "IPv6"}) {
		if name != "" do break
		keys := store_keys(store, family)
		if keys == nil do continue
		defer CF.Release(CF.TypeRef(keys))
		for i in 0 ..< CF.ArrayGetCount(keys) {
			key := text_of_cf(CF.ArrayGetValueAtIndex(keys, i))
			value := store_value(store, key)
			if value == nil do continue
			defer CF.Release(CF.TypeRef(value))
			interface := plist_text(value, "InterfaceName", "ConfirmedInterfaceName")
			if interface == "" || is_tunnel_name(interface) || strings.has_prefix(interface, "lo") do continue
			parts := strings.split(key, "/", context.temp_allocator)
			at := place_in_order(order, parts[len(parts) - 2])
			if at < best || name == "" do best, name = at, interface
		}
	}
	if name == "" do return

	client := intrinsics.objc_send(rawptr, Wifi_Client, "sharedWiFiClient")
	text := NS.String.alloc()->initWithOdinString(name)
	defer text->release()
	wifi := client != nil ? intrinsics.objc_send(rawptr, cast(^NS.Object)client, "interfaceWithName:", text) : nil
	if wifi == nil do return {kind = .Cable}
	place.kind = .Wifi
	place.name = text_of_cf(intrinsics.objc_send(rawptr, cast(^NS.Object)wifi, "ssid"))
	place.signature = router_signature(store, name)
	return
}

// Not the address of the access point instead: it is sent in the clear for everybody near, and a house can have several.
@(private = "file")
router_signature :: proc(store: rawptr, name: string) -> string {
	for family in ([?]string{"IPv4", "IPv6"}) {
		keys := store_keys(store, family)
		if keys == nil do continue
		defer CF.Release(CF.TypeRef(keys))
		for i in 0 ..< CF.ArrayGetCount(keys) {
			value := store_value(store, text_of_cf(CF.ArrayGetValueAtIndex(keys, i)))
			if value == nil do continue
			defer CF.Release(CF.TypeRef(value))
			if plist_text(value, "InterfaceName", "ConfirmedInterfaceName") != name do continue
			if signature := plist_text(value, "NetworkSignature"); signature != "" && !is_hidden_hardware(signature) do return signature
			if made := network_signature(family, plist_text(value, "ARPResolvedIPAddress", "Router"), plist_text(value, "ARPResolvedHardwareAddress")); made != "" do return made
		}
	}
	return ""
}

@(private = "file")
place_in_order :: proc(order: CF.ArrayRef, service: string) -> int {
	if order == nil do return max(int) - 1
	for i in 0 ..< CF.ArrayGetCount(order) do if text_of_cf(CF.ArrayGetValueAtIndex(order, i)) == service do return int(i)
	return max(int) - 1
}

// The caller releases what these two return.
@(private = "file")
store_keys :: proc(store: rawptr, family: string) -> CF.ArrayRef {
	pattern := cf_string(strings.concatenate({"State:/Network/Service/[^/]+/", family}, context.temp_allocator))
	defer CF.Release(CF.TypeRef(pattern))
	return SCDynamicStoreCopyKeyList(store, pattern)
}

@(private = "file")
store_value :: proc(store: rawptr, key: string) -> CF.DictionaryRef {
	name := cf_string(key)
	defer CF.Release(CF.TypeRef(name))
	value := SCDynamicStoreCopyValue(store, name)
	if value == nil do return nil
	if CF.GetTypeID(CF.TypeRef(value)) == CF.DictionaryGetTypeID() do return CF.DictionaryRef(value)
	CF.Release(CF.TypeRef(value))
	return nil
}
