package ice

import "core:fmt"
import "core:os"
import win "core:sys/windows"

foreign import private_advapi "system:Advapi32.lib"

@(default_calling_convention = "system", private = "file")
foreign private_advapi {
	ConvertStringSecurityDescriptorToSecurityDescriptorW :: proc(text: win.LPCWSTR, revision: win.DWORD, descriptor: ^win.PSECURITY_DESCRIPTOR, size: ^win.DWORD) -> win.BOOL ---
	SetFileSecurityW :: proc(path: win.LPCWSTR, parts: win.DWORD, descriptor: win.PSECURITY_DESCRIPTOR) -> win.BOOL ---
}

// Makes the folder for this user alone. What is made in it later is theirs alone as well.
private_folder :: proc(path: string) -> bool {
	os.make_directory_all(path)
	return os.is_dir(path) && only_this_user(path, "OICI")
}

private_close :: proc(path: string) { if os.exists(path) do only_this_user(path, "") }

private_append :: proc(path: string, bytes: []u8) -> bool {
	if len(bytes) == 0 do return true
	file, err := os.open(path, {.Write, .Create, .Append}, PRIVATE)
	if err != nil do return false
	defer os.close(file)
	n, write_err := os.write(file, bytes)
	return write_err == nil && n == len(bytes)
}

// Nothing comes from the folder above any more, and the list is for whoever runs this.
@(private = "file")
only_this_user :: proc(path, passes_on: string) -> bool {
	token: win.HANDLE
	if !win.OpenProcessToken(win.GetCurrentProcess(), win.TOKEN_QUERY, &token) do return false
	defer win.CloseHandle(token)
	room: [256]u8 = ---
	size: win.DWORD
	if !win.GetTokenInformation(token, .TokenUser, &room, len(room), &size) do return false
	name: win.LPCWSTR
	if !win.ConvertSidToStringSidW((^win.SID)((^win.TOKEN_USER)(&room).User.Sid), &name) do return false
	defer win.LocalFree(rawptr(name))
	user, _ := win.wstring_to_utf8(win.wstring(name), -1, context.temp_allocator)
	// The service runs as the system itself. Administrators can become that anyway, and one of them removes its folder one day.
	administrators := user == SERVICE_USER ? fmt.tprintf("(A;%s;FA;;;BA)", passes_on) : ""
	rule := win.utf8_to_wstring(fmt.tprintf("D:P(A;%s;FA;;;%s)%s", passes_on, user, administrators), context.temp_allocator)
	descriptor: win.PSECURITY_DESCRIPTOR
	if !ConvertStringSecurityDescriptorToSecurityDescriptorW(rule, 1, &descriptor, nil) do return false
	defer win.LocalFree(descriptor)
	DACL, PROTECTED :: 0x4, 0x80000000
	return bool(SetFileSecurityW(win.utf8_to_wstring(path, context.temp_allocator), DACL | PROTECTED, descriptor))
}
