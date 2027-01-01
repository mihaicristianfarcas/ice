package reading_prepare

import "core:fmt"
import "core:os"
import "core:strings"
import ice "../../src"

// Does for tests/filter_windows.ps1 what a reader does in Ice's window: chooses what is read and what is blocked, and has
// the certificate made.   reading_prepare FOLDER CERTIFICATE [site=…] [path=…] [block=SITE or ADDRESS] [allow=…] [mode=watch|ask|rules|lockdown]
// The certificate is written down for whoever makes this computer trust it. An old one stays.
main :: proc() {
	if len(os.args) < 3 { fmt.eprintln("reading_prepare FOLDER CERTIFICATE …"); os.exit(2) }
	folder := os.args[1]
	os.make_directory(folder)
	authority, is_there, _ := ice.authority_load(folder)
	if !is_there {
		problem: string
		if authority, problem = ice.authority_make(); problem == "" do problem = ice.authority_save(folder, authority)
		if problem != "" { fmt.eprintln(problem); os.exit(1) }
	}
	if err := os.write_entire_file(os.args[2], authority.certificate); err != nil { fmt.eprintln(err); os.exit(1) }

	p := ice.Preferences{is_set_up = true, firewall = ice.FIREWALL_DEFAULT, reading = ice.reading_default()}
	sites, paths: [dynamic]string
	rules: [dynamic]ice.Rule
	for word in os.args[3:] {
		name, _, value := strings.partition(word, "=")
		switch name {
		case "site": append(&sites, value)
		case "path": append(&paths, value)
		case "block", "allow":
			rule := ice.Rule{id = u64(len(rules) + 1), is_on = true, name = name == "block" ? "Not this" : "This", action = name == "block" ? .Block : .Allow}
			if _, is_address := ice.network_parse(value); is_address do rule.address = value
			else do rule.site = value
			append(&rules, rule)
		case "mode": p.firewall.mode = value == "ask" ? .Ask : value == "rules" ? .Rules : value == "lockdown" ? .Lockdown : .Watch
		}
	}
	p.reading.is_on, p.reading.sites, p.reading.paths = len(sites) + len(paths) > 0, sites[:], paths[:]
	p.firewall.rules = rules[:]
	ice.preferences_write(folder, &p)
}
