package ice

import "core:testing"
import "core:time"

@(test)
a_second_ice_finds_the_first_one :: proc(t: ^testing.T) {
	folder := folder_make(t)
	defer folder_remove(folder)
	testing.expect(t, !door_knock(folder), "nobody is there yet")
	d := door_open(folder, 0)
	if !testing.expect(t, d != nil) do return
	// Only whoever opened Ice gets to the door.
	when ODIN_OS != .Windows do testing.expect(t, is_only_ours(folder, "door"))
	testing.expect(t, !door_answer(d))
	testing.expect(t, door_knock(folder))
	was_heard := false
	for _ in 0 ..< 500 {
		if door_answer(d) { was_heard = true; break }
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, was_heard && !door_answer(d), "one knock is heard once")
	door_close(d)
	testing.expect(t, !door_knock(folder), "it is closed again")
}
