package ice

// What the filter asks others while a connection waits. They are procedures in a struct so that the tests can put their own
// in, and nothing else is.
Filter_Readers :: struct {
	decide:       proc(policy: ^Firewall_Policy, opening: Opening, now: Moment) -> (decision: Decision, may_change: bool),
	needs_signer: proc(policy: ^Firewall_Policy, program: ^Program, now: Moment) -> bool,
	identify:     proc(program: ^Program, only_signer: bool),
	hello:        proc(bytes: []u8) -> (hello: ^Hello, wants_more: bool),
	// The host lives until the end of the call from outside. `is_request`: it is a plain one, whether it names a host or not.
	request:      proc(bytes: []u8) -> (host: string, is_request, wants_more: bool),
	quic:         proc(r: ^Quic_Reader, datagram: []u8) -> (hello: ^Hello, wants_more: bool),
	dns:          proc(bytes: []u8, is_tcp: bool) -> ^Name_Question,
}

filter_readers :: proc() -> Filter_Readers {
	return {
		decide = policy_decide,
		needs_signer = policy_needs_signer,
		identify = proc(program: ^Program, only_signer: bool) { program_identify(program, only_signer) },
		hello = proc(bytes: []u8) -> (hello: ^Hello, wants_more: bool) { return tls_hello_parse(bytes) },
		request = proc(bytes: []u8) -> (host: string, is_request, wants_more: bool) {
			head, ok, more := http_opening_parse(bytes)
			return ok ? http_host_name(head) : "", ok, more
		},
		quic = quic_reader_feed,
		dns = proc(bytes: []u8, is_tcp: bool) -> ^Name_Question { return dns_parse(bytes, is_tcp) },
	}
}
