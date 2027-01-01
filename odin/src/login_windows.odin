package ice

import "core:os"
import "core:strings"
import win "core:sys/windows"

// Opens Ice when the reader logs in: one entry under their own Run key, which Task Manager shows and can turn off.

foreign import advapi32 "system:Advapi32.lib"

@(default_calling_convention = "system", private = "file")
foreign advapi32 {
	RegDeleteValueW :: proc(key: win.HKEY, name: cstring16) -> win.LSTATUS ---
}

@(private = "file")
RUN :: "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
@(private = "file")
NAME_THERE :: "Ice Odin"

login_is_on :: proc() -> bool {
	size: win.DWORD
	return win.RegGetValueW(win.HKEY_CURRENT_USER, win.L(RUN), win.L(NAME_THERE), win.RRF_RT_REG_SZ, nil, nil, &size) == 0
}

login_set :: proc(is_on: bool) -> (problem: string) {
	key: win.HKEY
	if win.RegOpenKeyExW(win.HKEY_CURRENT_USER, win.L(RUN), 0, win.KEY_SET_VALUE, &key) != 0 do return "Ice couldn’t change what opens when you log in."
	defer win.RegCloseKey(key)
	if !is_on {
		RegDeleteValueW(key, win.L(NAME_THERE))
		return login_is_on() ? "Ice couldn’t be taken off the list of what opens when you log in." : ""
	}
	program, err := os.get_executable_path(context.temp_allocator)
	if err != nil do return "Ice couldn’t be set to open when you log in."
	line := win.utf8_to_utf16(strings.concatenate({`"`, program, `" --background`, "\x00"}, context.temp_allocator), context.temp_allocator)
	if win.RegSetValueExW(key, win.L(NAME_THERE), 0, win.REG_SZ, cast(^win.BYTE)raw_data(line), win.DWORD(len(line) * 2)) != 0 do return "Ice couldn’t be set to open when you log in."
	return ""
}
