package ice

import win "core:sys/windows"

// Held until Ice ends, however that happens.
lock_take :: proc(path: string) -> bool {
	handle := win.CreateFileW(win.utf8_to_wstring(path, context.temp_allocator), win.GENERIC_WRITE, 0, nil, win.OPEN_ALWAYS, win.FILE_ATTRIBUTE_NORMAL, nil)
	return handle != win.INVALID_HANDLE_VALUE
}

Lock_State :: enum u8 { Unknown, Free, Taken }

// Whether another process holds it.
lock_state :: proc(path: string) -> Lock_State {
	handle := win.CreateFileW(win.utf8_to_wstring(path, context.temp_allocator), win.GENERIC_READ, win.FILE_SHARE_READ | win.FILE_SHARE_WRITE, nil, win.OPEN_EXISTING, win.FILE_ATTRIBUTE_NORMAL, nil)
	if handle != win.INVALID_HANDLE_VALUE { win.CloseHandle(handle); return .Free }
	switch win.GetLastError() {
	case win.ERROR_SHARING_VIOLATION: return .Taken
	case win.ERROR_FILE_NOT_FOUND, win.ERROR_PATH_NOT_FOUND: return .Free
	}
	return .Unknown
}
