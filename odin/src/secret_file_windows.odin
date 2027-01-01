package ice

import "core:crypto"
import "core:os"
import "core:strings"
import win "core:sys/windows"

// Files with a secret in them. They are in the reader's own folder, which other users can't open, and Windows encrypts them so
// that only this user on this computer can read them (DPAPI). A copy of the disk isn't enough.

foreign import crypt32 "system:crypt32.lib"

@(private = "file")
Blob :: struct { size: win.DWORD, data: [^]u8 }
@(private = "file")
NO_QUESTIONS :: 1 // CRYPTPROTECT_UI_FORBIDDEN

@(default_calling_convention = "system", private = "file")
foreign crypt32 {
	CryptProtectData :: proc(plain: ^Blob, about: cstring16, more: ^Blob, reserved, prompt: rawptr, flags: win.DWORD, out: ^Blob) -> win.BOOL ---
	CryptUnprotectData :: proc(hidden: ^Blob, about: ^cstring16, more: ^Blob, reserved, prompt: rawptr, flags: win.DWORD, out: ^Blob) -> win.BOOL ---
}

private_file_read :: proc(path: string, bytes_max: int) -> (bytes: []u8, is_there, is_read: bool) {
	if !os.exists(path) do return
	info, err := os.lstat(path, context.temp_allocator)
	if err != nil || info.type != .Regular || info.size > i64(bytes_max) do return nil, true, false
	hidden, err2 := os.read_entire_file(path, context.temp_allocator)
	if err2 != nil do return nil, true, false
	from, out := Blob{win.DWORD(len(hidden)), raw_data(hidden)}, Blob{}
	if !CryptUnprotectData(&from, nil, nil, nil, nil, NO_QUESTIONS, &out) do return nil, true, false
	bytes = make([]u8, int(out.size))
	copy(bytes, out.data[:out.size])
	crypto.zero_explicit(out.data, int(out.size))
	win.LocalFree(out.data)
	return bytes, true, true
}

private_file_write :: proc(path: string, bytes: []u8) -> bool {
	_ = os.make_directory_all(os.dir(path))
	from, out := Blob{win.DWORD(len(bytes)), raw_data(bytes)}, Blob{}
	if !CryptProtectData(&from, nil, nil, nil, nil, NO_QUESTIONS, &out) do return false
	defer win.LocalFree(out.data)
	beside := strings.concatenate({path, ".new"}, context.temp_allocator)
	if os.write_entire_file(beside, out.data[:out.size]) != nil do return false
	if os.rename(beside, path) == nil do return true
	os.remove(beside)
	return false
}

private_file_wipe :: proc(path: string) {
	info, err := os.lstat(path, context.temp_allocator)
	if err != nil || info.type != .Regular do return
	_ = os.write_entire_file(path, make([]u8, int(min(info.size, 1024 * 1024)), context.temp_allocator))
	os.remove(path)
}

tls_may_load :: proc(path: string) -> bool { return true } // only an administrator can change what is in those folders
