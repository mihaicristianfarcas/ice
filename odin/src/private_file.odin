package ice

import "core:os"
import "core:strings"

// Files that hold what Ice saw, its rules or its certificate. Only the person they are about can read them, from the first
// byte on: a file that is written first and locked afterwards can be opened by somebody in between.

PRIVATE :: os.Permissions{.Read_User, .Write_User}

// All of it or nothing: whoever reads it sees the old contents or the new ones, and never half of them.
file_replace :: proc(path: string, bytes: []u8) -> bool {
	fresh := strings.concatenate({path, ".new"}, context.temp_allocator)
	os.remove(fresh)
	file, err := os.open(fresh, {.Write, .Create, .Excl}, PRIVATE)
	if err != nil do return false
	n, write_err := os.write(file, bytes)
	// The new name can reach the disk before the contents do. A power cut would then leave an empty file.
	sync_err := os.sync(file)
	os.close(file)
	if write_err != nil || sync_err != nil || n != len(bytes) { os.remove(fresh); return false }
	return os.rename(fresh, path) == nil
}

file_length :: proc(path: string) -> int {
	info, err := os.stat(path, context.temp_allocator)
	return err == nil ? int(info.size) : 0
}

// Keeps only the beginning.
file_cut :: proc(path: string, length: int) -> bool {
	file, err := os.open(path, {.Write})
	if err != nil do return false
	defer os.close(file)
	return os.truncate(file, i64(length)) == nil
}
