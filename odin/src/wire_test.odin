package ice

import "core:math/rand"
import "core:slice"
import "core:testing"

@(private = "file")
sample_flow :: proc() -> ^Flow {
	p := new_clone(Program{path = "/usr/bin/curl", name = "curl", pid = -7, user = 501, signer = {kind = .Developer, team = "TEAM"}, injected = slice.clone([]string{"a.so", ""}, context.temp_allocator), ancestry = slice.clone([]Ancestor{{1, "init", "/sbin/init"}}, context.temp_allocator)}, context.temp_allocator)
	f := new_clone(Flow{id = 1 << 60, program = p, host = "例え.example", started = 1.5e9, remote_port = 443, state = .Blocked, flags = {.Odd_Place, .Injected}, blocked_by = "Rule"}, context.temp_allocator)
	f.hello = new_clone(Hello{name = "x.example", protocols = slice.clone([]string{"h2"}, context.temp_allocator), certificate = new_clone(Certificate_Info{issuer = "Ice"}, context.temp_allocator)}, context.temp_allocator)
	f.exchanges = make([dynamic]Exchange, context.temp_allocator)
	append(&f.exchanges, Exchange{id = 9, method = "GET", request_headers = slice.clone([]Header{{"a", "b"}}, context.temp_allocator), answer_body = slice.clone([]u8{0, 1, 255}, context.temp_allocator)})
	return f
}

@(test)
what_is_written_comes_back_the_same :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	f := sample_flow()
	bytes: [dynamic]u8
	wire_put(&bytes, Event(f))
	event, ok := wire_take(Event, bytes[:])
	if !testing.expect(t, ok) do return
	back := event.(^Flow)
	testing.expect_value(t, back.id, f.id)
	testing.expect_value(t, back.host, f.host)
	testing.expect_value(t, back.flags, f.flags)
	testing.expect_value(t, back.program.pid, -7)
	testing.expect_value(t, back.program.injected[0], "a.so")
	testing.expect_value(t, back.program.ancestry[0].path, "/sbin/init")
	testing.expect_value(t, back.hello.certificate.issuer, "Ice")
	testing.expect(t, slice.equal(back.exchanges[0].answer_body, []u8{0, 1, 255}))
	again: [dynamic]u8
	wire_put(&again, event)
	testing.expect(t, slice.equal(bytes[:], again[:]))
}

@(test)
an_older_ice_and_a_newer_one_understand_each_other :: proc(t: ^testing.T) {
	Old :: struct { a: int, b: string }
	New :: struct { a: int, b: string, c: []string, d: f64 }
	bytes := make([dynamic]u8, context.temp_allocator)
	wire_put(&bytes, []New{{1, "one", {"x"}, 2}, {2, "two", nil, 3}})
	olds, ok := wire_take([]Old, bytes[:], context.temp_allocator)
	testing.expect(t, ok && len(olds) == 2 && olds[1] == {2, "two"})
	clear(&bytes)
	wire_put(&bytes, []Old{{1, "one"}, {2, "two"}})
	news, fine := wire_take([]New, bytes[:], context.temp_allocator)
	testing.expect(t, fine && len(news) == 2 && news[1].b == "two" && news[1].d == 0)
}

// The memory tracker of the tests says so when something is left behind.
@(test)
damaged_bytes_are_refused_and_leave_nothing_behind :: proc(t: ^testing.T) {
	whole := make([dynamic]u8, context.temp_allocator)
	wire_put(&whole, Event(sample_flow()))
	request := make([dynamic]u8, context.temp_allocator)
	wire_put(&request, Request(Set_Firewall{FIREWALL_DEFAULT}))
	for n in 0 ..< len(whole) {
		if event, ok := wire_take(Event, whole[:n]); ok do wire_free(&event)
	}
	damaged := make([]u8, len(whole), context.temp_allocator)
	for _ in 0 ..< NOISE_ROUNDS {
		copy(damaged, whole[:])
		for _ in 0 ..= rand.int_max(4) do damaged[rand.int_max(len(damaged))] = u8(rand.uint32())
		if event, ok := wire_take(Event, damaged); ok do wire_free(&event)
		if r, ok := wire_take(Request, damaged[:min(len(damaged), len(request))]); ok do wire_free(&r)
	}
}
