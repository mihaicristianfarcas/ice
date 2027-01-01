#+build darwin
package ice

import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"

// Nothing here is installed, and nobody is asked for a password.

@(private = "file")
folder_make :: proc(name: string) -> string {
	context.random_generator = rand.default_random_generator()
	folder := fmt.tprintf("/tmp/%s-%x", name, rand.uint32())
	os.make_directory(folder)
	return folder
}

@(test)
launchd_can_read_the_definition_of_the_service :: proc(t: ^testing.T) {
	folder := folder_make("ice-plist")
	defer os.remove_all(folder)
	path := strings.concatenate({folder, "/service.plist"}, context.temp_allocator)
	testing.expect(t, service_write(path, transmute([]u8)string(SERVICE_PLIST)))
	out, code := program_output({"/usr/bin/plutil", "-lint", path}, 20 * time.Second, 4 * 1024)
	defer delete(out)
	testing.expectf(t, code == 0, "%s", string(out[:]))
}

@(test)
a_path_with_quotes_reaches_the_shell_of_the_administrator_as_it_is :: proc(t: ^testing.T) {
	folder := folder_make(`ice's "own" \ $(folder)`)
	defer os.remove_all(folder)
	path := strings.concatenate({folder, "/ice"}, context.temp_allocator)
	testing.expect(t, service_write(path, transmute([]u8)string("#!/bin/sh\necho \"$*\"\n"), true))
	script := service_script(path, "--install --owner 501", "Ice wants to watch in the background.")
	command, with, privileges := strings.partition(script, " with prompt ")
	testing.expect(t, with != "" && strings.has_suffix(privileges, "with administrator privileges"))
	// The same without the words that would ask for the password.
	out, code := program_output({"/usr/bin/osascript", "-e", command}, 20 * time.Second, 4 * 1024)
	defer delete(out)
	testing.expect_value(t, code, 0)
	testing.expect_value(t, strings.trim_space(string(out[:])), "service --install --owner 501")
}
