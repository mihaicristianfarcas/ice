#+build windows
package ice

import "core:os"
import "core:strings"
import "core:testing"

// Changes the proxy settings of whoever runs it, for a moment. So only where somebody said that this is fine, as a machine
// that is thrown away afterwards: ICE_MAY_CHANGE_SETTINGS=1.
@(test)
the_proxy_settings_are_put_back_as_they_were :: proc(t: ^testing.T) {
	if os.get_env("ICE_MAY_CHANGE_SETTINGS", context.temp_allocator) != "1" do return
	temporary, _ := os.temp_directory(context.temp_allocator)
	folder := strings.concatenate({temporary, "\\ice-proxy-test"}, context.temp_allocator)
	defer os.remove_all(folder)
	system_proxy_restore(folder) // nothing to put back
	testing.expect_value(t, system_proxy_set(folder, "http://127.0.0.1:9/ice-1.pac"), "")
	testing.expect_value(t, system_proxy_set(folder, "http://127.0.0.1:9/ice-2.pac"), "") // its own, so it may
	other := strings.concatenate({folder, "-other"}, context.temp_allocator)
	defer os.remove_all(other)
	testing.expect(t, system_proxy_set(other, "http://127.0.0.1:9/ice-3.pac") != "", "somebody else’s is left alone")
	system_proxy_restore(folder, "http://127.0.0.1:99/")
	testing.expect(t, system_proxy_set(other, "http://127.0.0.1:9/ice-3.pac") != "", "whoever waited for another Ice leaves it as it is")
	system_proxy_restore(folder, "http://127.0.0.1:9/")
	testing.expect_value(t, system_proxy_set(other, "http://127.0.0.1:9/ice-3.pac"), "")
	system_proxy_restore(other)
}
