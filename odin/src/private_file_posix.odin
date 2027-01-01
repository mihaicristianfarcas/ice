#+build darwin, linux
package ice

import "core:os"
import "core:strings"
import "core:sys/posix"

// Makes the folder for its owner alone, and closes an older one that others could look into.
private_folder :: proc(path: string) -> bool {
	os.make_directory_all(path, {.Read_User, .Write_User, .Execute_User})
	if !os.is_dir(path) do return false
	private_close(path, {.IRUSR, .IWUSR, .IXUSR})
	return true
}

// For what an earlier Ice left open to others. What belongs to somebody else, or leads somewhere else, stays as it is.
private_close :: proc(path: string, mode: posix.mode_t = {.IRUSR, .IWUSR}) {
	name := strings.clone_to_cstring(path, context.temp_allocator)
	info: posix.stat_t
	if posix.lstat(name, &info) != .OK || posix.S_ISLNK(info.st_mode) || info.st_uid != posix.geteuid() do return
	if info.st_mode & {.IRUSR, .IWUSR, .IXUSR, .IRGRP, .IWGRP, .IXGRP, .IROTH, .IWOTH, .IXOTH} != mode do posix.chmod(name, mode)
}

// Adds to the end, never through a link that somebody put there.
private_append :: proc(path: string, bytes: []u8) -> bool {
	if len(bytes) == 0 do return true
	fd := posix.open(strings.clone_to_cstring(path, context.temp_allocator), {.WRONLY, .CREAT, .APPEND, .NOFOLLOW, .CLOEXEC}, {.IRUSR, .IWUSR})
	if fd == -1 do return false
	defer posix.close(fd)
	for rest := bytes; len(rest) > 0; {
		n := posix.write(fd, raw_data(rest), len(rest))
		if n < 0 && posix.errno() == .EINTR do continue
		if n <= 0 do return false
		rest = rest[n:]
	}
	return true
}
