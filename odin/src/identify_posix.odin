#+build darwin, linux
package ice

import "core:strings"
import "core:sys/posix"

file_id :: proc(path: string) -> (id: File_Id, ok: bool) {
	s: posix.stat_t
	if path == "" || posix.stat(strings.clone_to_cstring(path, context.temp_allocator), &s) != .OK do return
	id = {device = u64(s.st_dev), inode = u64(s.st_ino), size = i64(s.st_size)}
	id.modified = i64(s.st_mtim.tv_sec) * 1e9 + i64(s.st_mtim.tv_nsec)
	id.changed = i64(s.st_ctim.tv_sec) * 1e9 + i64(s.st_ctim.tv_nsec)
	return id, true
}

// Without links on the way. The path itself when nothing is there.
path_real :: proc(path: string) -> string {
	real := posix.realpath(strings.clone_to_cstring(path, context.temp_allocator))
	if real == nil do return path
	defer posix.free(rawptr(real))
	return strings.clone(string(real), context.temp_allocator)
}
