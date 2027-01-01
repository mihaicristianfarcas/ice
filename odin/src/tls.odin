package ice

import "core:c"
import "core:dynlib"
import "core:reflect"
import "core:sync"

// OpenSSL 3, which speaks TLS for Ice. It isn't part of Ice: it is loaded when somebody wants to read along, and when it isn't
// there Ice says so. Only what is listed here is used of it.
//
// It never touches a socket. Ice moves the bytes itself, between the sockets and OpenSSL's buffers (`BIO`), so that one thread
// can serve every connection and nothing ever waits inside the library.

Tls :: struct {
	using ssl:    Tls_Ssl,
	using crypto: Tls_Crypto,
	is_there:     bool,
}

Tls_Hello_Callback :: #type proc "c" (ssl: rawptr, alert: ^c.int, data: rawptr) -> c.int
Tls_Choose_Callback :: #type proc "c" (ssl: rawptr, out: ^[^]u8, length: ^u8, offered: [^]u8, offered_length: c.uint, data: rawptr) -> c.int
Tls_Certificate_Callback :: #type proc "c" (ssl: rawptr, certificate, key: ^rawptr) -> c.int

Tls_Ssl :: struct {
	TLS_method:                       proc "c" () -> rawptr,
	SSL_CTX_new:                      proc "c" (method: rawptr) -> rawptr,
	SSL_CTX_free:                     proc "c" (ctx: rawptr),
	SSL_CTX_ctrl:                     proc "c" (ctx: rawptr, what: c.int, number: c.long, data: rawptr) -> c.long,
	SSL_CTX_set_options:              proc "c" (ctx: rawptr, options: u64) -> u64,
	SSL_CTX_set_verify:               proc "c" (ctx: rawptr, mode: c.int, callback: rawptr),
	SSL_CTX_set_default_verify_paths: proc "c" (ctx: rawptr) -> c.int,
	SSL_CTX_get_cert_store:           proc "c" (ctx: rawptr) -> rawptr,
	SSL_CTX_get0_param:               proc "c" (ctx: rawptr) -> rawptr,
	SSL_CTX_set_client_hello_cb:      proc "c" (ctx: rawptr, callback: Tls_Hello_Callback, data: rawptr),
	SSL_CTX_set_alpn_select_cb:       proc "c" (ctx: rawptr, callback: Tls_Choose_Callback, data: rawptr),
	SSL_CTX_set_client_cert_cb:       proc "c" (ctx: rawptr, callback: Tls_Certificate_Callback),
	SSL_CTX_set_num_tickets:          proc "c" (ctx: rawptr, count: c.size_t) -> c.int,
	SSL_new:                          proc "c" (ctx: rawptr) -> rawptr,
	SSL_free:                         proc "c" (ssl: rawptr),
	SSL_ctrl:                         proc "c" (ssl: rawptr, what: c.int, number: c.long, data: rawptr) -> c.long,
	SSL_set_bio:                      proc "c" (ssl, reads, writes: rawptr),
	SSL_set_ex_data:                  proc "c" (ssl: rawptr, index: c.int, data: rawptr) -> c.int,
	SSL_get_ex_data:                  proc "c" (ssl: rawptr, index: c.int) -> rawptr,
	SSL_set_connect_state:            proc "c" (ssl: rawptr),
	SSL_set_accept_state:             proc "c" (ssl: rawptr),
	SSL_do_handshake:                 proc "c" (ssl: rawptr) -> c.int,
	SSL_read:                         proc "c" (ssl: rawptr, to: [^]u8, size: c.int) -> c.int,
	SSL_write:                        proc "c" (ssl: rawptr, from: [^]u8, size: c.int) -> c.int,
	SSL_shutdown:                     proc "c" (ssl: rawptr) -> c.int,
	SSL_get_error:                    proc "c" (ssl: rawptr, result: c.int) -> c.int,
	SSL_get0_param:                   proc "c" (ssl: rawptr) -> rawptr,
	SSL_set1_host:                    proc "c" (ssl: rawptr, name: cstring) -> c.int,
	SSL_set_hostflags:                proc "c" (ssl: rawptr, flags: c.uint),
	SSL_set_alpn_protos:              proc "c" (ssl: rawptr, list: [^]u8, size: c.uint) -> c.int, // 0 is fine
	SSL_get0_alpn_selected:           proc "c" (ssl: rawptr, name: ^[^]u8, length: ^c.uint),
	SSL_get_peer_cert_chain:          proc "c" (ssl: rawptr) -> rawptr,
	SSL_get_verify_result:            proc "c" (ssl: rawptr) -> c.long,
	SSL_use_certificate:              proc "c" (ssl, certificate: rawptr) -> c.int,
	SSL_use_PrivateKey:               proc "c" (ssl, key: rawptr) -> c.int,
	SSL_client_hello_get0_ext:        proc "c" (ssl: rawptr, kind: c.uint, out: ^[^]u8, length: ^c.size_t) -> c.int,
	SSL_get_version:                  proc "c" (ssl: rawptr) -> cstring,
}

Tls_Crypto :: struct {
	OpenSSL_version_num:            proc "c" () -> c.ulong,
	BIO_new:                        proc "c" (kind: rawptr) -> rawptr,
	BIO_s_mem:                      proc "c" () -> rawptr,
	BIO_read:                       proc "c" (bio: rawptr, to: [^]u8, size: c.int) -> c.int,
	BIO_write:                      proc "c" (bio: rawptr, from: [^]u8, size: c.int) -> c.int,
	BIO_ctrl:                       proc "c" (bio: rawptr, what: c.int, number: c.long, data: rawptr) -> c.long,
	d2i_X509:                       proc "c" (into: ^rawptr, from: ^[^]u8, size: c.long) -> rawptr,
	i2d_X509:                       proc "c" (certificate: rawptr, to: ^[^]u8) -> c.int,
	X509_free:                      proc "c" (certificate: rawptr),
	d2i_AutoPrivateKey:             proc "c" (into: ^rawptr, from: ^[^]u8, size: c.long) -> rawptr,
	EVP_PKEY_free:                  proc "c" (key: rawptr),
	X509_STORE_add_cert:            proc "c" (store, certificate: rawptr) -> c.int,
	X509_VERIFY_PARAM_set1_ip_asc:  proc "c" (param: rawptr, address: cstring) -> c.int,
	X509_VERIFY_PARAM_set_flags:    proc "c" (param: rawptr, flags: c.ulong) -> c.int,
	X509_verify_cert_error_string:  proc "c" (error: c.long) -> cstring,
	OPENSSL_sk_num:                 proc "c" (stack: rawptr) -> c.int,
	OPENSSL_sk_value:               proc "c" (stack: rawptr, index: c.int) -> rawptr,
	OPENSSL_thread_stop:            proc "c" (),
	ERR_clear_error:                proc "c" (),
}

// What the headers call macros, by the names they have there.
SSL_CTRL_MODE :: 33
SSL_CTRL_SET_SESS_CACHE_MODE :: 44
SSL_CTRL_SET_TLSEXT_HOSTNAME :: 55
SSL_CTRL_CHAIN_CERT :: 89
SSL_CTRL_SET_MIN_PROTO_VERSION :: 123
SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER :: 2
SSL_MODE_RELEASE_BUFFERS :: 0x10
TLS1_2_VERSION :: 0x0303
SSL_OP_NO_TICKET :: u64(1) << 14
SSL_OP_NO_COMPRESSION :: u64(1) << 17
SSL_OP_NO_RENEGOTIATION :: u64(1) << 30
SSL_VERIFY_PEER :: 1
SSL_ERROR_WANT_READ :: 2
SSL_ERROR_WANT_X509_LOOKUP :: 4
SSL_ERROR_ZERO_RETURN :: 6
SSL_ERROR_WANT_CLIENT_HELLO_CB :: 11
SSL_CLIENT_HELLO_SUCCESS :: 1
SSL_CLIENT_HELLO_RETRY :: -1
SSL_TLSEXT_ERR_OK :: 0
SSL_TLSEXT_ERR_NOACK :: 3
BIO_C_SET_BUF_MEM_EOF_RETURN :: 130
X509_V_FLAG_PARTIAL_CHAIN :: 0x80000
X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS :: 4

TLS_MISSING :: "Reading along needs OpenSSL 3, and it isn’t on " + THIS_COMPUTER + ". " + TLS_HOW

tls_loaded: Tls // for OpenSSL's callbacks. Everybody else goes through `tls_load`
@(private = "file")
loading: sync.Mutex

// Loaded once, and it stays: OpenSSL registers things of its own that outlive any use of it. nil when it isn't there.
tls_load :: proc() -> ^Tls {
	sync.guard(&loading)
	if tls_loaded.is_there do return &tls_loaded
	for pair in tls_files() {
		if !tls_may_load(pair[0]) || !tls_may_load(pair[1]) do continue
		t: Tls
		handle, handle2: dynlib.Library
		// libssl needs the other one, and finds the same copy when that is there already.
		handle2 = tls_library(&t.crypto, pair[1]) or_continue
		is_whole: bool
		if handle, is_whole = tls_library(&t.ssl, pair[0]); is_whole && t.OpenSSL_version_num() >> 28 == 3 {
			tls_loaded = t
			tls_loaded.is_there = true
			return &tls_loaded
		}
		if handle != nil do dynlib.unload_library(handle)
		dynlib.unload_library(handle2)
	}
	return nil
}

@(private = "file")
tls_library :: proc(table: ^$T, path: string) -> (handle: dynlib.Library, ok: bool) {
	handle = dynlib.load_library(path) or_return
	for field in reflect.struct_fields_zipped(T) {
		at, is_there := dynlib.symbol_address(handle, field.name)
		if !is_there {
			dynlib.unload_library(handle)
			return nil, false
		}
		(cast(^rawptr)(uintptr(table) + field.offset))^ = at
	}
	return handle, true
}

// ── One end of an encrypted connection ──

// One end of an encrypted connection: what goes in from the socket, and what comes out for it.
Tls_End :: struct { ssl, reads, writes: rawptr }

tls_end_make :: proc(t: ^Tls, ctx: rawptr, is_server: bool, data: rawptr) -> (e: Tls_End, ok: bool) {
	e.ssl = t.SSL_new(ctx)
	if e.ssl == nil do return
	e.reads, e.writes = t.BIO_new(t.BIO_s_mem()), t.BIO_new(t.BIO_s_mem())
	if e.reads == nil || e.writes == nil {
		// Not yet the connection's, so nobody else frees them. Nothing is freed that isn't there.
		if e.reads != nil || e.writes != nil do t.SSL_set_bio(e.ssl, e.reads, e.writes)
		t.SSL_free(e.ssl)
		return {}, false
	}
	t.SSL_set_bio(e.ssl, e.reads, e.writes)
	// Empty means that more may come, until `tls_end_is_over`.
	t.BIO_ctrl(e.reads, BIO_C_SET_BUF_MEM_EOF_RETURN, -1, nil)
	t.SSL_set_ex_data(e.ssl, 0, data)
	if is_server do t.SSL_set_accept_state(e.ssl)
	else do t.SSL_set_connect_state(e.ssl)
	return e, true
}

// It has the two buffers with it.
tls_end_free :: proc(t: ^Tls, e: ^Tls_End) {
	if e.ssl != nil do t.SSL_free(e.ssl)
	e^ = {}
}

tls_end_give :: proc(t: ^Tls, e: Tls_End, bytes: []u8) -> bool {
	return len(bytes) == 0 || int(t.BIO_write(e.reads, raw_data(bytes), c.int(len(bytes)))) == len(bytes)
}

// The socket has ended. If the other side hadn't said goodbye before that, reading fails from now on, as it should.
tls_end_is_over :: proc(t: ^Tls, e: Tls_End) { t.BIO_ctrl(e.reads, BIO_C_SET_BUF_MEM_EOF_RETURN, 0, nil) }

// What OpenSSL wants on the way to the other side.
tls_end_take :: proc(t: ^Tls, e: Tls_End, to: ^[dynamic]u8) -> (count: int) {
	if e.ssl == nil do return
	piece: [16 * 1024]u8 = ---
	for {
		n := int(t.BIO_read(e.writes, raw_data(piece[:]), len(piece)))
		if n <= 0 do return
		append(to, ..piece[:n])
		count += n
	}
}

// The certificates the other side showed, its own first. As DER, in the temporary memory.
TLS_CHAIN_MAX :: 16
tls_end_chain :: proc(t: ^Tls, e: Tls_End, allocator := context.temp_allocator) -> [][]u8 {
	stack := t.SSL_get_peer_cert_chain(e.ssl)
	if stack == nil do return nil
	chain := make([dynamic][]u8, allocator)
	for i in 0 ..< min(t.OPENSSL_sk_num(stack), TLS_CHAIN_MAX) {
		certificate := t.OPENSSL_sk_value(stack, i)
		size := t.i2d_X509(certificate, nil)
		if size <= 0 do break
		bytes := make([]u8, int(size), allocator)
		at := raw_data(bytes)
		t.i2d_X509(certificate, &at)
		append(&chain, bytes)
	}
	return chain[:]
}

tls_certificate :: proc(t: ^Tls, der: []u8) -> rawptr {
	at := raw_data(der)
	return t.d2i_X509(nil, &at, c.long(len(der)))
}

tls_key :: proc(t: ^Tls, der: []u8) -> rawptr {
	at := raw_data(der)
	return t.d2i_AutoPrivateKey(nil, &at, c.long(len(der)))
}
