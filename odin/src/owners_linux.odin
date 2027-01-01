package ice

import "core:encoding/endian"
import "core:fmt"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/linux"
import "core:sys/posix"

// Which program a packet belongs to, while the packet waits.
//
// The kernel says at once which socket sent it, by its number, and which user. Which program has that socket open is only
// written down the other way round, in /proc. The program that opened a connection just now mostly opens the next one as
// well, or has only just been started, so these are looked at first. The rest takes some milliseconds on a full desktop.

@(private = "file")
RECENT_PIDS :: 24
@(private = "file")
PROGRAMS_KEPT :: 512

@(private = "file")
Kept_Program :: struct { program: ^Program, started: u64, exe: string }

Owners :: struct {
	diag:     posix.FD,
	recent:   [RECENT_PIDS]i32, // the last one first
	programs: Recent(i32, Kept_Program),
	buffer:   []u8,
}

owners_make :: proc() -> (o: Owners) {
	o.diag = netlink_open(NETLINK_SOCK_DIAG)
	o.buffer = make([]u8, 32 * 1024)
	o.programs = {limit = PROGRAMS_KEPT, drops = proc(_: i32, k: Kept_Program) { program_free(k.program); delete(k.exe) }}
	return
}

owners_free :: proc(o: ^Owners) {
	if o.diag != -1 do posix.close(o.diag)
	recent_free(&o.programs)
	delete(o.buffer)
}

// The ends as this computer sees them. The program stays the table's, until the next one is asked for. `noted` is the user
// that came with the packet: a lookup that is answered at once can be over before anybody asks for its socket, and then the
// user is all that is known. Only holding the packet back would help, and watching never does that.
owners_find :: proc(o: ^Owners, transport: Transport, local, remote: Address, local_port, remote_port: u16, noted: u32) -> ^Program {
	inode, user, ok := socket_of(o, transport, local, remote, local_port, remote_port)
	if !ok do user = noted
	pid := ok && inode != 0 ? pid_of(o, inode) : 0
	return owners_program(o, pid, user)
}

owners_program :: proc(o: ^Owners, pid: i32, user: u32) -> ^Program {
	started, exe := process_mark(pid)
	if known := recent_get(&o.programs, pid); known != nil {
		// A number can belong to another program by now, and a program can become another one without a new number.
		if known.started == started && known.exe == exe && (pid > 0 || known.program.user == user) do return known.program
		recent_remove(&o.programs, pid)
	}
	p := program_of(pid, user)
	if pid <= 0 {
		// Not somebody else's, as it would be for a window without rights: it has ended, or the kernel itself did it.
		delete(p.name)
		p.name, p.is_system = strings.clone("Unknown program"), false
	}
	recent_add(&o.programs, pid, Kept_Program{p, started, strings.clone(exe)})
	return p
}

@(private = "file")
process_mark :: proc(pid: i32) -> (started: u64, exe: string) {
	if pid <= 0 do return
	if text, err := os.read_entire_file(fmt.tprintf("/proc/%d/stat", pid), context.temp_allocator); err == nil {
		// The name is in brackets, and can have spaces and brackets of its own.
		rest := string(text)[strings.last_index_byte(string(text), ')') + 1:]
		words := strings.fields(rest, context.temp_allocator)
		if len(words) > 19 do started, _ = strconv.parse_u64(words[19], 10)
	}
	buffer := make([]u8, 4 * 1024, context.temp_allocator)
	if n, err := linux.readlink(fmt.ctprintf("/proc/%d/exe", pid), buffer); err == .NONE do exe = string(buffer[:n])
	return
}

// ── The kernel’s list of sockets ──

// One socket, as `sock_diag` wants to be asked: destroy or look up.
diag_request :: proc(kind, flags: u16, transport: Transport, local, remote: Address, local_port, remote_port: u16) -> (b: [72]u8) {
	NOBODY_KNOWS :: 0xffffffff // the cookie
	endian.unchecked_put_u32le(b[0:], len(b))
	endian.unchecked_put_u16le(b[4:], kind)
	endian.unchecked_put_u16le(b[6:], flags | NL_REQUEST)
	b[16], b[17] = local.is_v6 ? 10 : 2, transport == .TCP ? IP_TCP : IP_UDP
	endian.unchecked_put_u32le(b[20:], 0xffffffff)
	endian.unchecked_put_u16be(b[24:], local_port)
	endian.unchecked_put_u16be(b[26:], remote_port)
	from, to := local.bytes, remote.bytes
	copy(b[28:44], from[:])
	copy(b[44:60], to[:])
	endian.unchecked_put_u32le(b[64:], NOBODY_KNOWS)
	endian.unchecked_put_u32le(b[68:], NOBODY_KNOWS)
	return
}

DIAG_BY_FAMILY :: 20
DIAG_DESTROY :: 21

// For a connection that comes in this is the socket that listens.
@(private = "file")
socket_of :: proc(o: ^Owners, transport: Transport, local, remote: Address, local_port, remote_port: u16) -> (inode: u64, user: u32, ok: bool) {
	inode, user, ok = socket_ask(o, diag_request(DIAG_BY_FAMILY, 0, transport, local, remote, local_port, remote_port), transport)
	// UDP wants the ends the other way round, as the packet that would arrive has them. Older kernels didn't.
	if transport == .UDP && (!ok || inode == 0) do inode, user, ok = socket_ask(o, diag_request(DIAG_BY_FAMILY, 0, transport, remote, local, remote_port, local_port), transport)
	return
}

@(private = "file")
socket_ask :: proc(o: ^Owners, request: [72]u8, transport: Transport) -> (inode: u64, user: u32, ok: bool) {
	request := request
	for netlink_receive(o.diag, o.buffer, false) != nil {} // an answer that came too late
	if posix.send(o.diag, raw_data(request[:]), len(request), {}) < 0 do return
	rest := netlink_receive(o.diag, o.buffer, true)
	m := nl_next(&rest) or_return
	// The user is at 64 of the row, and the number of the socket behind it.
	if m.kind != DIAG_BY_FAMILY || len(m.body) < 72 do return
	return u64(endian.unchecked_get_u32le(m.body[68:])), endian.unchecked_get_u32le(m.body[64:]), true
}

@(private = "file")
pid_of :: proc(o: ^Owners, inode: u64) -> i32 {
	has :: proc(pid: i32, inode: u64) -> bool {
		walk := Socket_Walk{pid = pid}
		defer socket_walk_end(&walk)
		for n in socket_walk_next(&walk) do if n == inode do return true
		return false
	}
	for pid, i in o.recent do if pid > 0 && has(pid, inode) {
		copy(o.recent[1:i + 1], o.recent[:i])
		o.recent[0] = pid
		return pid
	}
	folder, err := linux.open("/proc", {.DIRECTORY, .CLOEXEC})
	if err != .NONE do return 0
	defer linux.close(folder)
	pids := make([dynamic]i32, context.temp_allocator)
	entries: [16 * 1024]u8
	for {
		n, got := linux.getdents(folder, entries[:])
		if got != .NONE || n <= 0 do break
		offset := 0
		for entry in linux.dirent_iterate_buf(entries[:n], &offset) do if pid, is_number := strconv.parse_int(linux.dirent_name(entry), 10); is_number do append(&pids, i32(pid))
	}
	slice.reverse_sort(pids[:])
	for pid in pids do if !slice.contains(o.recent[:], pid) && has(pid, inode) {
		copy(o.recent[1:], o.recent[:RECENT_PIDS - 1])
		o.recent[0] = pid
		return pid
	}
	return 0
}

// ── Netlink sockets ──

NETLINK_SOCK_DIAG :: 4
NETLINK_NETFILTER :: 12
SOL_NETLINK :: 270

// -1 when there is none.
netlink_open :: proc(protocol: i32, groups: ..i32) -> posix.FD {
	fd := posix.socket(posix.AF(16), posix.Sock(3 | 0o2000000), posix.Protocol(protocol)) // raw, and closed for programs that are started
	if fd == -1 do return -1
	address := [3]u32{16, 0, 0}
	if posix.bind(fd, cast(^posix.sockaddr)&address, size_of(address)) != .OK { posix.close(fd); return -1 }
	// A kernel that doesn't answer must not hold the thread.
	wait := posix.timeval{tv_sec = 1}
	posix.setsockopt(fd, posix.SOL_SOCKET, .RCVTIMEO, &wait, size_of(wait))
	ADD_MEMBERSHIP :: 1
	for group in groups {
		group := group
		if posix.setsockopt(fd, SOL_NETLINK, posix.Sock_Option(ADD_MEMBERSHIP), &group, size_of(group)) != .OK { posix.close(fd); return -1 }
	}
	return fd
}

netlink_option :: proc(fd: posix.FD, level, option, value: i32) -> bool {
	value := value
	return posix.setsockopt(fd, level, posix.Sock_Option(option), &value, size_of(value)) == .OK
}

// One datagram, which can have several messages. nil when there is none. `is_lost`: the kernel had more than would fit.
netlink_receive :: proc(fd: posix.FD, buffer: []u8, waits: bool, is_lost: ^bool = nil) -> []u8 {
	DONT_WAIT :: 0x40
	for {
		n := posix.recv(fd, raw_data(buffer), len(buffer), waits ? {} : transmute(posix.Msg_Flags)i32(DONT_WAIT))
		if n >= 0 do return buffer[:n]
		#partial switch posix.errno() {
		case .EINTR:
		case .ENOBUFS: if is_lost != nil do is_lost^ = true; else do return nil
		case: return nil
		}
	}
}

// Sends one request and reads what the kernel says to it. 0 is a yes, otherwise the kernel's number for what is wrong.
netlink_request :: proc(fd: posix.FD, message, buffer: []u8) -> (code: i32) {
	if posix.send(fd, raw_data(message), len(message), {}) < 0 do return i32(posix.errno())
	for {
		rest := netlink_receive(fd, buffer, true)
		if rest == nil do return -1
		for m in nl_next(&rest) do if m.kind == NL_ERROR && len(m.body) >= 4 do return -i32(endian.unchecked_get_u32le(m.body))
	}
}
