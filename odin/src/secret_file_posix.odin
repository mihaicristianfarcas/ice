#+build darwin, linux
package ice

import "core:os"
import "core:strings"
import "core:sys/posix"

// Files with a secret in them. Nobody but this user can open one, from its first byte on, and a link somebody put in its place
// is never followed.

// `bytes` belongs to the caller also when it wasn't read. Not `is_there`: there is no such file.
private_file_read :: proc(path: string, bytes_max: int) -> (bytes: []u8, is_there, is_read: bool) {
	fd := posix.open(strings.clone_to_cstring(path, context.temp_allocator), {.CLOEXEC, .NOFOLLOW})
	if fd == -1 do return nil, posix.errno() != .ENOENT, false
	defer posix.close(fd)
	info: posix.stat_t
	if posix.fstat(fd, &info) != .OK || !posix.S_ISREG(info.st_mode) || info.st_size > posix.off_t(bytes_max) do return nil, true, false
	bytes = make([]u8, int(info.st_size))
	for at := 0; at < len(bytes); {
		n := posix.read(fd, raw_data(bytes[at:]), uint(len(bytes)) - uint(at))
		if n < 0 && posix.errno() == .EINTR do continue
		if n <= 0 do return bytes, true, false
		at += int(n)
	}
	return bytes, true, true
}

// Beside the old one first, so that there is always a whole one.
private_file_write :: proc(path: string, bytes: []u8) -> bool {
	_ = os.make_directory_all(os.dir(path), os.Permissions{.Read_User, .Write_User, .Execute_User})
	beside := strings.clone_to_cstring(strings.concatenate({path, ".new"}, context.temp_allocator), context.temp_allocator)
	posix.unlink(beside)
	fd := posix.open(beside, {.WRONLY, .CREAT, .EXCL, .CLOEXEC, .NOFOLLOW}, {.IRUSR, .IWUSR})
	if fd == -1 do return false
	is_whole := true
	for at := 0; at < len(bytes); {
		n := posix.write(fd, raw_data(bytes[at:]), uint(len(bytes)) - uint(at))
		if n < 0 && posix.errno() == .EINTR do continue
		if n <= 0 { is_whole = false; break }
		at += int(n)
	}
	is_whole = posix.fsync(fd) == .OK && is_whole
	is_whole = posix.close(fd) == .OK && is_whole
	if is_whole && posix.rename(beside, strings.clone_to_cstring(path, context.temp_allocator)) == 0 do return true
	posix.unlink(beside)
	return false
}

private_file_wipe :: proc(path: string) {
	name := strings.clone_to_cstring(path, context.temp_allocator)
	fd := posix.open(name, {.WRONLY, .CLOEXEC, .NOFOLLOW})
	if fd == -1 do return // a link, or nothing
	info: posix.stat_t
	is_file := posix.fstat(fd, &info) == .OK && posix.S_ISREG(info.st_mode)
	if is_file {
		zeros: [4096]u8
		for left := min(int(info.st_size), 1024 * 1024); left > 0; {
			n := posix.write(fd, raw_data(zeros[:]), uint(min(left, len(zeros))))
			if n <= 0 do break
			left -= int(n)
		}
		posix.fsync(fd)
	}
	posix.close(fd)
	if is_file do posix.unlink(name)
}

is_root :: proc() -> bool { return posix.geteuid() == 0 }

// Whether nobody but root can change what is at this path.
is_roots_alone :: proc(path: string) -> bool {
	info: posix.stat_t
	if posix.stat(strings.clone_to_cstring(path, context.temp_allocator), &info) != .OK do return false
	return info.st_uid == 0 && info.st_mode & {.IWGRP, .IWOTH} == {}
}

// Whoever can change the library is whoever Ice is. As root it only takes what nobody but root can change, along the whole way
// there. Homebrew's belongs to the reader, so on a Mac it serves the reader's own Ice and not a part of it that runs as root.
tls_may_load :: proc(path: string) -> bool {
	if !is_root() || !strings.contains(path, "/") do return true // a bare name: the system's own loader looks in the system's folders
	whole := posix.realpath(strings.clone_to_cstring(path, context.temp_allocator))
	if whole == nil do return false
	defer posix.free(rawptr(whole))
	// The way there can lead over a link that somebody else can change, so both count.
	for start in ([?]string{path, string(whole)}) do for at := start; ; at = os.dir(at) {
		if !is_roots_alone(at) do return false
		if len(at) <= 1 do break
	}
	return true
}
