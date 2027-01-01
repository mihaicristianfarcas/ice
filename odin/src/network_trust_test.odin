package ice

import "base:runtime"
import "core:math/rand"
import "core:testing"

@(private = "file")
HOME_ROUTER :: "IPv4.Router=192.168.0.1;IPv4.RouterHardwareAddress=00:00:5e:00:53:01"
@(private = "file")
CAFE_ROUTER :: "IPv4.Router=172.16.0.1;IPv4.RouterHardwareAddress=aa:bb:cc:dd:ee:ff"
@(private = "file")
EVIL_ROUTER :: "IPv4.Router=10.0.0.1;IPv4.RouterHardwareAddress=de:ad:be:ef:00:01"

@(private = "file")
home := Network_Place{.Wifi, "Home", ""}
@(private = "file")
cafe := Network_Place{.Wifi, "Café", ""}
@(private = "file")
station := Network_Place{.Wifi, "Station", ""}
@(private = "file")
cable := Network_Place{kind = .Cable}

// Goes from one network to the next, as the app does it.
@(private = "file")
Traveller :: struct { trust: Network_Trust, mode: Firewall_Mode }

@(private = "file")
traveller :: proc(mode := Firewall_Mode.Watch, is_new := false) -> Traveller {
	trusted := make([]Trusted_Network, is_new ? 0 : 1, context.temp_allocator)
	if !is_new do trusted[0] = {"", "Home"}
	return {{is_on = true, trusted = trusted, strict_mode = .Rules}, mode}
}

@(private = "file")
join :: proc(c: ^Traveller, p: Network_Place) -> Firewall_Mode {
	if next, changes := network_change(&c.trust, p, c.mode); changes do c.mode = next
	return c.mode
}

@(test)
stricter_where_nobody_is_trusted_and_back_to_what_it_was :: proc(t: ^testing.T) {
	for own in Firewall_Mode {
		c := traveller(own)
		testing.expect_value(t, join(&c, home), own)
		testing.expect_value(t, join(&c, cafe), own == .Watch ? .Rules : own)
		testing.expect_value(t, join(&c, home), own)
		testing.expect(t, !c.trust.held.is_held)
	}
	// Asking is stricter than following the rules, though it comes before it in the enum.
	c := traveller(.Rules)
	c.trust.strict_mode = .Ask
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Ask)
	testing.expect_value(t, join(&c, cable), Firewall_Mode.Rules)
}

@(test)
what_the_reader_chooses_on_such_a_network_stands :: proc(t: ^testing.T) {
	c := traveller()
	join(&c, cafe)
	c.mode = .Lockdown
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Lockdown)
	testing.expect_value(t, join(&c, home), Firewall_Mode.Lockdown)
	c = traveller()
	join(&c, cafe)
	c.mode = .Watch
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Watch)
	testing.expect_value(t, join(&c, home), Firewall_Mode.Watch)
	// The next one is another network.
	testing.expect_value(t, join(&c, station), Firewall_Mode.Rules)
	join(&c, home)
}

@(test)
between_two_networks_nothing_gets_looser :: proc(t: ^testing.T) {
	c := traveller()
	join(&c, cafe)
	testing.expect_value(t, join(&c, {}), Firewall_Mode.Rules)
	testing.expect_value(t, join(&c, station), Firewall_Mode.Rules)
	testing.expect_value(t, join(&c, cable), Firewall_Mode.Watch)
	// What is blocked there stays blocked at home, and at home there is nothing to remember.
	join(&c, cafe)
	network_set_mode_elsewhere(&c.trust, .Rules)
	testing.expect_value(t, join(&c, home), Firewall_Mode.Rules)
	network_set_mode_elsewhere(&c.trust, .Lockdown)
	testing.expect(t, !c.trust.held.is_held)
}

@(test)
ice_can_be_quit_on_one_network_and_opened_on_the_next :: proc(t: ^testing.T) {
	c := traveller()
	join(&c, cafe)
	bytes: [dynamic]u8
	defer delete(bytes)
	wire_put(&bytes, c.trust.held)
	wire_free(&c.trust.held)
	ok: bool
	c.trust.held, ok = wire_take(Network_Held, bytes[:])
	testing.expect(t, ok)
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Rules)
	testing.expect_value(t, join(&c, home), Firewall_Mode.Watch)
}

@(test)
nothing_changes_without_a_trusted_network_or_when_it_is_off :: proc(t: ^testing.T) {
	c := traveller(is_new = true)
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Watch)
	c = traveller()
	c.trust.is_on = false
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Watch)
	c.trust.is_on = true
	// A network without a name isn’t trusted.
	testing.expect_value(t, join(&c, {kind = .Wifi}), Firewall_Mode.Rules)
	c.trust.strict_mode = .Lockdown
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Lockdown)
	c.trust.strict_mode = .Rules
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Rules)
	c.trust.trusted = network_trust(c.trust.trusted, cafe)
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Watch)
	c.trust.trusted = network_untrust(c.trust.trusted, cafe)
	testing.expect_value(t, join(&c, cafe), Firewall_Mode.Rules)
	// Also while this computer is offline.
	c.trust.is_on = false
	testing.expect_value(t, join(&c, {}), Firewall_Mode.Watch)
}

@(test)
another_router_with_the_same_name_isnt_trusted :: proc(t: ^testing.T) {
	real, evil := Network_Place{.Wifi, "Home", HOME_ROUTER}, Network_Place{.Wifi, "Home", EVIL_ROUTER}
	c := traveller()
	// The name alone was enough until its router is known.
	testing.expect(t, network_is_trusted(c.trust.trusted, real) && network_is_trusted(c.trust.trusted, evil))
	c.trust.trusted = network_trust(c.trust.trusted, real)
	testing.expect_value(t, len(c.trust.trusted), 1)
	testing.expect_value(t, join(&c, real), Firewall_Mode.Watch)
	testing.expect_value(t, join(&c, evil), Firewall_Mode.Rules)
	testing.expect_value(t, join(&c, home), Firewall_Mode.Rules)
	// Without the name it is still the same router, and keeps the name it had.
	testing.expect_value(t, join(&c, {.Wifi, "", HOME_ROUTER}), Firewall_Mode.Watch)
	c.trust.trusted = network_trust(c.trust.trusted, {.Wifi, "", HOME_ROUTER})
	testing.expect_value(t, c.trust.trusted[0].name, "Home")
	testing.expect_value(t, len(network_untrust(c.trust.trusted, evil)), 1)
	testing.expect_value(t, len(network_untrust(c.trust.trusted, home)), 0)
	testing.expect_value(t, network_router(HOME_ROUTER), "192.168.0.1")
}

@(test)
a_name_that_comes_late_keeps_what_the_reader_chose :: proc(t: ^testing.T) {
	c := traveller()
	testing.expect_value(t, join(&c, {.Wifi, "", CAFE_ROUTER}), Firewall_Mode.Rules)
	c.mode = .Watch
	testing.expect_value(t, join(&c, {.Wifi, "Café", CAFE_ROUTER}), Firewall_Mode.Watch)
	join(&c, home)
}

@(test)
the_router_is_read_from_the_tables_of_linux :: proc(t: ^testing.T) {
	routes := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\ntun0\t00000000\t0100080A\t0003\t0\t0\t10\t00000000\t0\t0\t0\nwlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\neth0\t00000000\t0101A8C0\t0003\t0\t0\t700\t00000000\t0\t0\t0\nwlan0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
	name, router, ok := route_default(routes, {"tun0"})
	testing.expect(t, ok && name == "wlan0" && router == address_v4(192, 168, 0, 1))
	table := "IP address       HW type     Flags       HW address            Mask     Device\n192.168.0.1      0x1         0x2         00:00:5E:00:53:01     *        wlan0\n"
	testing.expect_value(t, network_signature("IPv4", "192.168.0.1", arp_find(table, "192.168.0.1", "wlan0")), HOME_ROUTER)
	testing.expect_value(t, arp_find(table, "192.168.0.1", "eth0"), "")
	for hidden in ([?]string{"", "00:00:00:00:00:00", "02:00:00:00:00:00", "2:0:0:0:0:0"}) do testing.expect_value(t, network_signature("IPv4", "192.168.0.1", hidden), "")

	state: rand.Default_Random_State
	context.random_generator = noise(&state, 12)
	for _ in 0 ..< NOISE_ROUNDS {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		route_default(string(damaged(transmute([]u8)routes)), {"tun0"})
		arp_find(string(damaged(transmute([]u8)table)), "192.168.0.1", "wlan0")
		network_router(string(damaged(transmute([]u8)string(HOME_ROUTER))))
	}
}

@(test)
this_computer_says_which_network_it_is_on :: proc(t: ^testing.T) {
	place := network_place()
	// Nothing is promised about what it is, only that a cable has no name, and that nothing hidden counts as a router.
	if place.kind != .Wifi do testing.expect(t, place.name == "" && place.signature == "")
	testing.expect(t, !is_hidden_hardware(place.signature))
}
