#+build darwin, linux
package ice

import "core:strings"
import "core:sys/posix"

// Held until Ice ends, however that happens.
lock_take :: proc(path: string) -> bool {
	fd := posix.open(strings.clone_to_cstring(path, context.temp_allocator), {.RDWR, .CREAT, .CLOEXEC}, {.IRUSR, .IWUSR})
	if fd == -1 do return false
	whole := posix.flock{l_type = .WRLCK, l_whence = i16(posix.Whence.SET)}
	return posix.fcntl(fd, .SETLK, &whole) != -1
}

Lock_State :: enum u8 { Unknown, Free, Taken }

// Whether another process holds it. Never for a lock of this process: letting go of the file here would let go of the lock.
lock_state :: proc(path: string) -> Lock_State {
	fd := posix.open(strings.clone_to_cstring(path, context.temp_allocator), {.CLOEXEC})
	if fd == -1 do return posix.errno() == .ENOENT ? .Free : .Unknown
	defer posix.close(fd)
	whole := posix.flock{l_type = .WRLCK, l_whence = i16(posix.Whence.SET)}
	if posix.fcntl(fd, .GETLK, &whole) == -1 do return .Unknown
	return whole.l_type == .UNLCK ? .Free : .Taken
}
