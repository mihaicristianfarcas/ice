package ice

import "core:slice"
import "core:strings"

// A moment the reader marked: which programs and places were known then. Compared with what came later it says what is new
// since something was installed, or since the computer was left alone.

Snapshot :: struct {
	name:         string,
	at:           Moment,
	apps:         []string, // see `program_app_key`. These five are sorted
	places:       []string, // everywhere that anybody went
	pairs:        []string, // "program|place"
	starters:     []string, // what starts programs by itself
	files:        []Snapshot_File, // by their path
	connections:  int,
}
Snapshot_File :: struct { path, sha256: string }

@(private = "file")
sorted_keys :: proc(set: map[string]bool) -> []string {
	keys, _ := slice.map_keys(set, context.temp_allocator)
	slice.sort(keys)
	return keys
}

@(private = "file")
has :: proc(sorted: []string, key: string) -> bool { _, found := slice.binary_search(sorted, key); return found }

// Its texts are those of the connections, and its lists are temporary: write it with `record_set_snapshot`.
snapshot_make :: proc(name: string, flows: []^Flow, at: Moment) -> (m: Snapshot) {
	apps, places, pairs, starters := make(map[string]bool, context.temp_allocator), make(map[string]bool, context.temp_allocator), make(map[string]bool, context.temp_allocator), make(map[string]bool, context.temp_allocator)
	hashes := make(map[string]string, context.temp_allocator)
	for f in flows {
		p, key, place := f.program, program_app_key(f.program), flow_place(f)
		apps[key], places[place], pairs[known_key(key, place)] = true, true, true
		if p.starts_by != "" do starters[p.starts_by] = true
		if p.path != "" && p.sha256 != "" do hashes[p.path] = p.sha256
	}
	files := make([dynamic]Snapshot_File, context.temp_allocator)
	for path, sha256 in hashes do append(&files, Snapshot_File{path, sha256})
	slice.sort_by(files[:], proc(a, b: Snapshot_File) -> bool { return a.path < b.path })
	return {name, at, sorted_keys(apps), sorted_keys(places), sorted_keys(pairs), sorted_keys(starters), files[:], len(flows)}
}

New_Program :: struct { program: ^Program, connections: int, out, inn: u64, places: []string }
Changed_File :: struct { program: ^Program, before: string }
New_Place :: struct { flow: ^Flow, place: string, is_new_to_all: bool, connections: int, out, inn: u64 } // the first connection there
New_Warning :: struct { flow: ^Flow, finding: Finding }

Snapshot_Difference :: struct {
	snapshot:    Snapshot,
	connections: int,
	out, inn:    u64,
	programs:    []New_Program,
	files:       []Changed_File,
	starters:    []string,
	places:      []New_Place,
	warnings:    []New_Warning,
}

// What the connections that began after the mark have that wasn't there before. Everything lives in the temporary allocator.
snapshot_compare :: proc(snapshot: Snapshot, flows: []^Flow) -> (d: Snapshot_Difference) {
	context.allocator = context.temp_allocator
	d.snapshot = snapshot
	programs, places := make(map[string]^New_Program), make(map[string]^New_Place)
	seen_places := make(map[string]bool) // of the new programs, each of theirs once
	lists := make(map[string]^[dynamic]string)
	files := make(map[string]Changed_File)
	starters, told := make(map[string]bool), make(map[string]bool)
	warnings := make([dynamic]New_Warning)
	for f in flows {
		if f.started < snapshot.at do continue
		p, key, place := f.program, program_app_key(f.program), flow_place(f)
		pair := known_key(key, place)
		d.connections += 1
		d.out += f.out
		d.inn += f.inn
		if !has(snapshot.apps, key) {
			one := programs[key]
			if one == nil {
				one = new_clone(New_Program{program = p})
				programs[key], lists[key] = one, new([dynamic]string)
			}
			one.connections += 1
			one.out += f.out
			one.inn += f.inn
			if !seen_places[pair] { seen_places[pair] = true; append(lists[key], place) }
		}
		if p.path != "" && p.sha256 != "" {
			at, was_there := slice.binary_search_by(snapshot.files, p.path, proc(a: Snapshot_File, path: string) -> slice.Ordering { return a.path < path ? .Less : a.path > path ? .Greater : .Equal })
			if was_there && snapshot.files[at].sha256 != p.sha256 do files[p.path] = {p, snapshot.files[at].sha256}
		}
		if p.starts_by != "" && !has(snapshot.starters, p.starts_by) do starters[p.starts_by] = true
		if !address_is_nearby(f.remote) && !address_is_loopback(f.remote) && !has(snapshot.pairs, pair) {
			one := places[pair]
			if one == nil {
				one = new_clone(New_Place{flow = f, place = place, is_new_to_all = !has(snapshot.places, place)})
				places[pair] = one
			}
			one.connections += 1
			one.out += f.out
			one.inn += f.inn
		}
		for finding in f.findings do if finding.severity >= .Warning {
			name := strings.concatenate({p.name, "|", place, "|", flag_code(finding.flag)})
			if told[name] do continue
			told[name] = true
			append(&warnings, New_Warning{f, finding})
		}
	}
	new_programs := make([dynamic]New_Program)
	for key, one in programs { slice.sort(lists[key][:]); one.places = lists[key][:]; append(&new_programs, one^) }
	slice.sort_by(new_programs[:], proc(a, b: New_Program) -> bool { return a.out + a.inn != b.out + b.inn ? a.out + a.inn > b.out + b.inn : a.program.name < b.program.name })
	changed := make([dynamic]Changed_File)
	for _, one in files do append(&changed, one)
	slice.sort_by(changed[:], proc(a, b: Changed_File) -> bool { return a.program.path < b.program.path })
	new_places := make([dynamic]New_Place)
	for _, one in places do append(&new_places, one^)
	slice.sort_by(new_places[:], proc(a, b: New_Place) -> bool {
		if a.is_new_to_all != b.is_new_to_all do return a.is_new_to_all
		return a.out + a.inn != b.out + b.inn ? a.out + a.inn > b.out + b.inn : a.place < b.place
	})
	slice.sort_by(warnings[:], proc(a, b: New_Warning) -> bool { return a.finding.severity != b.finding.severity ? a.finding.severity > b.finding.severity : a.finding.title < b.finding.title })
	d.programs, d.files, d.starters, d.places, d.warnings = new_programs[:], changed[:], sorted_keys(starters), new_places[:], warnings[:]
	return
}
