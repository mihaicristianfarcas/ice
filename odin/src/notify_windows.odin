package ice

import "core:mem"
import "core:time"
import win "core:sys/windows"

@(private = "file")
SHOWN_FOR :: 8 * time.Second // Windows takes the words away together with the mark they belong to

// A mark of its own next to the clock, for as long as the words are there. The one SDL made can't say anything.
notice_show :: proc(title, body: string) {
	window := win.CreateWindowExW(0, win.L("STATIC"), win.L("Ice"), 0, 0, 0, 0, 0, win.HWND_MESSAGE, nil, nil, nil)
	if window == nil do return
	defer win.DestroyWindow(window)
	data := win.NOTIFYICONDATAW{hWnd = window, uID = 1, uFlags = win.NIF_INFO | win.NIF_ICON | win.NIF_TIP}
	data.cbSize = size_of(data)
	data.hIcon = win.LoadIconW(nil, cstring16(win._IDI_APPLICATION))
	put :: proc(to: []u16, text: string) {
		wide := win.utf8_to_utf16(text, context.temp_allocator)
		n := min(len(wide), len(to) - 1)
		// Half a letter at the end would be none.
		if n > 0 && n < len(wide) && wide[n - 1] >= 0xd800 && wide[n - 1] < 0xdc00 do n -= 1
		mem.copy(raw_data(to), raw_data(wide), n * 2)
		to[n] = 0
	}
	put(data.szTip[:], "Ice"); put(data.szInfoTitle[:], title); put(data.szInfo[:], body)
	if !win.Shell_NotifyIconW(win.NIM_ADD, &data) do return
	time.sleep(SHOWN_FOR)
	win.Shell_NotifyIconW(win.NIM_DELETE, &data)
}
