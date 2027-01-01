package ice

import "base:runtime"
import "core:math/rand"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "core:time"

// Made-up traffic, so that the interface can be worked on and shown without anyone's real connections: `ice --demo`.
// Every site and address is reserved for documentation. The same cast as in Ice/Dev/DemoTraffic.swift.

@(private = "file")
Demo_Place :: struct {
	host:     string,
	address:  Address,
	port:     u16,
	owner:    Owner,
	out, inn: [2]f64,
	lasts:    [2]f64,
}

@(private = "file")
Demo_Source :: struct {
	program: Program, // its texts are constants, or live as long as the demo
	places:  []Demo_Place,
	pace:    f64, // connections in a minute
}

@(private = "file")
Demo_Open :: struct { id: u64, ends: Moment, out, inn: f64 }

Demo :: struct {
	arena:   virtual.Arena, // for the texts of the sources
	sources: [dynamic]Demo_Source,
	open:    [dynamic]Demo_Open,
	next_id: u64,
}

@(private = "file")
between :: proc(r: [2]f64) -> f64 { return r[0] + (r[1] - r[0]) * rand.float64() }

@(private = "file")
app_program :: proc(name, file: string) -> Program {
	when ODIN_OS == .Darwin {
		folder := file == "Safari" || strings.contains_rune(file, 'ü') || file[0] > 0x7f ? "/Applications/" : "/System/Applications/"
		return {name = name, path = strings.concatenate({folder, file, ".app/Contents/MacOS/", file}), parent = ""}
	} else when ODIN_OS == .Windows {
		return {name = name, path = strings.concatenate({"C:\\Program Files\\", file, "\\", file, ".exe"})}
	} else {
		return {name = name, path = strings.concatenate({"/usr/bin/", strings.to_lower(file)})}
	}
}

DEMO_TOOL :: "/opt/homebrew/bin/fetchit" when ODIN_OS == .Darwin else "C:\\Program Files\\Fetchit\\fetchit.exe" when ODIN_OS == .Windows else "/usr/bin/fetchit"

demo_make :: proc(is_worst: bool, now: Moment) -> ^Demo {
	d := new(Demo)
	d.open = make([dynamic]Demo_Open)
	_ = virtual.arena_init_growing(&d.arena)
	context.allocator = virtual.arena_allocator(&d.arena)
	north, harbour := Owner{"Northwind Networks", 64500, "DE"}, Owner{"Harbour Hosting", 64500, "NL"}
	usual_out, usual_in, usual_time := [2]f64{400, 9_000}, [2]f64{2_000, 400_000}, [2]f64{0.3, 14}
	add :: proc(d: ^Demo, program: Program, pace: f64, places: ..Demo_Place) {
		p := program
		p.file_name = file_name(p.path)
		if p.pid == 0 do p.pid = i32(400 + len(d.sources) * 17)
		append(&d.sources, Demo_Source{p, slice.clone(places), pace})
	}
	add(d, app_program("Safari", "Safari"), 7,
		{"news.example.com", address_v4(203, 0, 113, 10), 443, north, usual_out, usual_in, usual_time},
		{"images.news.example.com", address_v4(203, 0, 113, 11), 443, north, usual_out, {90_000, 4e6}, usual_time},
		{"maps.example.org", address_v4(203, 0, 113, 40), 443, harbour, usual_out, usual_in, usual_time},
		{"video.example.net", address_v4(203, 0, 113, 90), 443, north, usual_out, {2e6, 30e6}, {20, 160}},
		{"count.adwatch.example", address_v4(198, 51, 100, 77), 443, {"Adwatch", 64510, "US"}, usual_out, {100, 900}, usual_time})
	add(d, app_program("Mail", "Mail"), 0.6, {"imap.papermail.example", address_v4(192, 0, 2, 25), 993, {"Paper Mail", 64500, "CH"}, usual_out, usual_in, {60, 280}})
	add(d, app_program("Music", "Music"), 1.4,
		{"stream.tunes.example", address_v4(203, 0, 113, 120), 443, north, usual_out, {600_000, 9e6}, {10, 90}},
		{"covers.tunes.example", address_v4(203, 0, 113, 121), 443, north, usual_out, usual_in, usual_time})
	add(d, app_program("Photos", "Photos"), 0.4, {"upload.lakeside.example", address_v4(192, 0, 2, 80), 443, {"Lakeside Cloud", 64500, "FI"}, {9e6, 60e6}, {20_000, 60_000}, {40, 200}})
	tool, odd := DEMO_TOOL, "/private/tmp/.cache/updater"
	shells := [2]string{"zsh, started by Terminal", "zsh"}
	when ODIN_OS == .Linux do odd = "/tmp/.cache/updater"
	when ODIN_OS == .Windows {
		odd = "C:\\Users\\you\\AppData\\Local\\Temp\\updater.exe"
		shells = {"PowerShell, started by Terminal", "PowerShell"}
	}
	add(d, {name = "fetchit", path = tool, command = "fetchit list --limit 20", parents = shells[0], parent = shells[1]}, 1.2,
		Demo_Place{"api.example.dev", address_v4(203, 0, 113, 60), 443, harbour, usual_out, {8_000, 90_000}, {0.4, 2}})
	add(d, app_program("Maps", "Maps"), 0.7, {"tiles.atlas.example", address_v4(198, 51, 100, 12), 443, {"Harbour Hosting", 64500, "FR"}, usual_out, usual_in, usual_time})
	add(d, {name = "updater", path = odd, command = strings.concatenate({odd, " --quiet"}), parents = shells[1], parent = shells[1], changed_at = now - 240}, 0.9,
		Demo_Place{"", address_v4(198, 51, 100, 200), 8443, {"Unlisted Hosting", 64500, "SC"}, {40_000, 300_000}, {200, 900}, {1, 3}})
	add(d, {name = "trustd", path = "/usr/libexec/trustd", is_system = true}, 1, Demo_Place{"certs.example.org", address_v4(203, 0, 113, 200), 443, north, usual_out, {900, 4_000}, usual_time})
	add(d, {name = "apsd", path = "/usr/libexec/apsd", is_system = true}, 0.3, Demo_Place{"push.example.org", address_v4(203, 0, 113, 201), 5223, north, usual_out, {200, 2_000}, {100, 280}})
	add(d, {name = "timed", path = "/usr/libexec/timed", is_system = true}, 0.4, Demo_Place{"time.example.org", address_v4(203, 0, 113, 202), 123, north, {48, 48}, {48, 48}, {0.02, 0.05}})
	if is_worst {
		long_place, _ := address_parse("2001:db8:85a3::8a2e:370:7334")
		add(d, app_program("Überraschend langer Programmname für Tests", "Überraschend"), 3,
			{"a-very-long-subdomain-that-nobody-would-type.region-eu-central-1.internal-load-balancer.example.com", long_place, 443, {"An Exceptionally Verbose Network Operator of Nowhere", 64500, "DE"}, usual_out, usual_in, usual_time})
		add(d, app_program("微信开发者工具", "微信开发者工具"), 1, {"例え.example", address_v4(203, 0, 113, 5), 443, north, usual_out, usual_in, usual_time})
		add(d, {name = "x", path = "/usr/local/bin/x"}, 1, Demo_Place{"t.example", address_v4(203, 0, 113, 6), 443, north, {}, {}, usual_time})
		for i in 0 ..< 60 {
			n := [?]u8{u8('0' + i / 10), u8('0' + i % 10)}
			name := strings.concatenate({"tool-", string(n[:])})
			add(d, {name = name, path = strings.concatenate({"/usr/local/bin/", name})}, 0.5,
				Demo_Place{strings.concatenate({"service-", string(n[:]), ".example.com"}), address_v4(198, 51, 100, u8(i + 1)), 443, harbour, usual_out, usual_in, usual_time})
		}
	}
	return d
}

demo_free :: proc(d: ^Demo) {
	delete(d.open)
	virtual.arena_destroy(&d.arena)
	free(d)
}

@(private = "file")
demo_flow :: proc(d: ^Demo, s: ^Demo_Source, at: Moment) -> (f: ^Flow, place: ^Demo_Place) {
	place = &s.places[rand.int_max(len(s.places))]
	d.next_id += 1
	f = new(Flow)
	f.id, f.program = d.next_id, program_clone(&s.program)
	f.host = strings.clone(place.host)
	f.started = at
	if place.host != "" {
		wait := between({0.009, 0.045})
		f.lookup = {at, at + wait, address_v4(192, 0, 2, 53), 1}
		f.started = at + wait + 0.002
	}
	f.last_moved = f.started
	f.local, f.remote = address_v4(192, 168, 1, 4), place.address
	f.local_port, f.remote_port = u16(between({49_152, 65_000})), place.port
	f.transport = place.port == 123 ? .UDP : .TCP
	f.owner = place.owner
	if place.port != 123 do f.greeting, f.secured_at = true, f.started + 0.021
	return
}

// Bytes come in bursts, the way pages load and uploads stall.
@(private = "file")
burst :: proc(total: f64, steps: int) -> []f64 {
	parts := make([]f64, max(1, steps), context.temp_allocator)
	sum := 0.0
	for &p in parts {
		p = rand.float64() < 0.45 ? between({0.1, 1}) : 0
		sum += p
	}
	if sum == 0 { parts[0] = 1; sum = 1 }
	for &p in parts do p *= total / sum
	return parts
}

// The last five minutes, at once.
demo_past :: proc(d: ^Demo, now: Moment, events: ^[dynamic]Event) {
	flows := make([dynamic]^Flow, context.temp_allocator)
	for &s in d.sources do for _ in 0 ..< max(1, int(s.pace * 5)) {
		f, place := demo_flow(d, &s, now - between({4, 295}))
		ends := f.started + between(place.lasts)
		out, inn := between(place.out), between(place.inn)
		length := min(ends, now) - f.started
		share := ends > now ? length / (ends - f.started) : 1
		steps := clamp(int(length), 1, 60)
		sent, received := burst(out * share, steps), burst(inn * share, steps)
		for i in 0 ..< steps {
			activity_add(&f.activity, 0.03 + length * f64(i) / f64(steps), u64(sent[i]), u64(received[i]))
			f.out += u64(sent[i])
			f.inn += u64(received[i])
		}
		f.last_moved = min(ends, now)
		if ends > now do append(&d.open, Demo_Open{f.id, ends, out - f64(f.out), inn - f64(f.inn)})
		else do f.ended, f.state = ends, .Closed
		append(&flows, f)
	}
	// One that came in by itself.
	d.next_id += 1
	f := new(Flow)
	helper := Program{name = "File sharing", path = "/usr/libexec/sharingd", file_name = "sharingd", is_system = true, pid = 300}
	f.id, f.program, f.started, f.last_moved = d.next_id, program_clone(&helper), now - 120, now - 20
	f.local, f.remote, f.local_port, f.remote_port = address_v4(192, 168, 1, 4), address_v4(192, 168, 1, 23), 7000, 52_310
	f.is_inbound, f.out, f.inn, f.owner = true, 900, 2_300, owner_of(address_v4(192, 168, 1, 23))
	activity_add(&f.activity, 0.1, 900, 2_300)
	append(&flows, f)
	{
		heap := context.allocator
		context.allocator = virtual.arena_allocator(&d.arena)
		demo_special(d, now, &flows, heap)
	}
	slice.sort_by(flows[:], proc(a, b: ^Flow) -> bool { return a.started < b.started })
	append(events, Sees{true, true, true})
	for flow in flows do append(events, flow)
}

// The next second.
demo_step :: proc(d: ^Demo, now: Moment, events: ^[dynamic]Event) {
	#reverse for &o, i in d.open {
		left := o.ends - now
		is_last := left <= 0
		if is_last || rand.float64() < 0.5 {
			share := is_last ? 1 : min(1, between({0.5, 2.5}) / max(1, left))
			out, inn := max(0, o.out * share), max(0, o.inn * share)
			o.out -= out
			o.inn -= inn
			append(events, Flow_Moved{o.id, now, u64(out), u64(inn)})
		}
		if is_last {
			append(events, Flow_Closed{o.id, now})
			ordered_remove(&d.open, i)
		}
	}
	for &s in d.sources do if rand.float64() < s.pace / 60 {
		f, place := demo_flow(d, &s, now - 0.05)
		append(events, f)
		append(&d.open, Demo_Open{f.id, f.started + between(place.lasts), between(place.out), between(place.inn)})
	}
}

demo_icons :: proc(m: ^Monitor, d: ^Demo, events: ^[dynamic]Event) {
	for &s in d.sources do if !s.program.is_system {
		if key := icon_path(s.program.path); key != "" do append(events, Icon_Found{strings.clone(s.program.path), icon_of(m, s.program.path)})
	}
}

demo_scenario: string // "", "worst" or "empty"

// Stands in for the network, which has no schedule of its own.
demo_run :: proc(m: ^Monitor) {
	if demo_scenario == "empty" do return
	d := demo_make(demo_scenario == "worst", now_moment())
	defer demo_free(d)
	events := make([dynamic]Event)
	defer delete(events)
	demo_past(d, now_moment(), &events)
	demo_icons(m, d, &events)
	for {
		monitor_give(m, events[:])
		clear(&events)
		if !monitor_rest(m, time.Second, time.Second) do break
		demo_step(d, now_moment(), &events)
	}
}

// For pictures: the same traffic every time.
rand_seeded :: proc() -> runtime.Random_Generator {
	@(static) state: rand.Default_Random_State
	state = rand.create(7)
	return rand.default_random_generator(&state)
}

// One place that only totals are left of. It goes with the explorer.
older_demo :: proc(e: ^Explorer, now: Moment) -> ^Older {
	o := new(Older)
	_ = virtual.arena_init_growing(&o.arena, 64 * 1024)
	kept := virtual.arena_allocator(&o.arena)
	o.reach, o.until = strings.clone(SPAN_LABEL[.Week], kept), f64(hour_of(now - 2 * 86_400))
	pairs := make([]Older_Pair, 1, kept)
	first: string
	for line in e.board.lines do if !line.app.is_system { first = line.app.id; break }
	for f in e.store.flows {
		app := app_of(f.program)
		if app.id != first do continue
		pairs[0].app = {strings.clone(app.id, kept), strings.clone(app.name, kept), false, app.icon}
		pairs[0].app_key = strings.clone(program_app_key(f.program), kept)
		break
	}
	pairs[0].site, pairs[0].destination = {"site:archive.example.net", "archive.example.net"}, "files.archive.example.net"
	hours := make([]Older_Hour, 3, kept)
	for &h, i in hours do h = {at = o.until - f64(22 - i) * 3_600, out = 40_000, inn = 9_000_000 * u64(i + 1), connections = 2 + i}
	pairs[0].hours = hours
	o.pairs = pairs
	return o
}
