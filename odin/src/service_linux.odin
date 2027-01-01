package ice

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

// Installing on Linux: a unit of systemd. The program lies in /opt/ice-odin, what it keeps in /var/lib/ice-odin.

SERVICE_FOLDER :: "/var/lib/ice-odin"
SERVICE_RUN_FOLDER :: "/run/ice-odin"
@(private = "file")
PROGRAM_FOLDER :: "/opt/ice-odin"
@(private = "file")
UNIT :: "/etc/systemd/system/ice-odin.service"

// What it may do: change the firewall, record packets, look at the open files of other users' programs, and give its socket
// to its owner. Nothing it starts gets more than that. It can't write anywhere but to its own folders. The numbers under
// /proc/sys stay writable, because the kernel's counts have to be switched on there and off again.
@(private = "file")
UNIT_TEXT :: `[Unit]
Description=Ice, which shows and controls the programs that go online
Wants=network-pre.target
Before=network-pre.target
StartLimitIntervalSec=60
StartLimitBurst=6

[Service]
ExecStart=/opt/ice-odin/ice service
ExecStopPost=/opt/ice-odin/ice service --clean
Restart=on-failure
RestartSec=1
TimeoutStopSec=15
Environment=LD_LIBRARY_PATH=/opt/ice-odin HOME=/var/lib/ice-odin
StateDirectory=ice-odin
StateDirectoryMode=0700
RuntimeDirectory=ice-odin
RuntimeDirectoryMode=0755
UMask=0077
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_CHOWN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`

@(private = "file")
SYSTEMD_MISSING :: "Ice’s service needs systemd, which this computer doesn’t run."

service_presence :: proc() -> Service_Presence {
	if !os.exists("/run/systemd/system") do return .Unsupported
	return service_presence_of(UNIT, PROGRAM_FOLDER)
}

// Both ask for the administrator in the way the system does it. `problem` is in words for the reader, and lives until the
// temporary memory of the thread is freed. They wait for the person at the keyboard, so never on the main thread.
service_install :: proc() -> (problem: string) { return ask("--install") }
service_remove :: proc() -> (problem: string) { return ask("--remove") }

@(private = "file")
ask :: proc(what: string) -> (problem: string) {
	path, err := os.get_executable_path(context.temp_allocator)
	if err != nil do return "Ice doesn’t find its own program."
	asks := ""
	for place in ([?]string{"/usr/bin/pkexec", "/usr/local/bin/pkexec"}) do if os.exists(place) { asks = place; break }
	if asks == "" do return fmt.tprintf("There is nothing here that can ask for your password. Run this in a terminal: sudo '%s' service %s", path, what)
	DISMISSED, NOT_ALLOWED :: 126, 127
	out, code := service_ask_admin({asks, path, "service", what})
	return service_answer(out, code, code == DISMISSED || code == NOT_ALLOWED)
}

@(private = "file")
system_does :: proc(arguments: ..string) -> bool {
	command := make([dynamic]string, context.temp_allocator)
	append(&command, os.exists("/usr/bin/systemctl") ? "/usr/bin/systemctl" : "/bin/systemctl")
	append(&command, ..arguments)
	out, code := program_output(command[:], time.Minute, 4 * 1024)
	delete(out)
	return code == 0
}

service_install_here :: proc(owner: string) -> (problem: string) {
	if !os.exists("/run/systemd/system") do return SYSTEMD_MISSING
	// Without anybody who asked, root did.
	if !service_put_program(PROGRAM_FOLDER, library_path("libSDL3")) do return "Ice couldn’t be copied to " + PROGRAM_FOLDER + "."
	if !service_put_owner(owner != "" ? owner : "0") do return "Ice couldn’t write to " + SERVICE_FOLDER + "."
	if !service_write(UNIT, transmute([]u8)string(UNIT_TEXT)) do return "Ice couldn’t write " + UNIT + "."
	if !system_does("daemon-reload") || !system_does("enable", "ice-odin.service") || !system_does("restart", "ice-odin.service") do return "systemd didn’t start Ice’s service. “systemctl status ice-odin” says more."
	return ""
}

service_remove_here :: proc() -> (problem: string) {
	system_does("disable", "--now", "ice-odin.service")
	service_clean()
	os.remove(UNIT)
	system_does("daemon-reload")
	system_does("reset-failed", "ice-odin.service")
	for folder in ([?]string{PROGRAM_FOLDER, SERVICE_FOLDER, SERVICE_RUN_FOLDER}) do os.remove_all(folder)
	if os.exists(UNIT) || os.exists(PROGRAM_FOLDER) || os.exists(SERVICE_FOLDER) do return "Some of Ice’s files are still there, in " + PROGRAM_FOLDER + " or " + SERVICE_FOLDER + "."
	return ""
}

// The file a library was loaded from, "" when it is a part of the program.
@(private = "file")
library_path :: proc(name: string) -> string {
	maps, err := os.read_entire_file("/proc/self/maps", context.temp_allocator)
	if err != nil do return ""
	rest := string(maps)
	for row in strings.split_lines_iterator(&rest) do if at := strings.index_byte(row, '/'); at >= 0 && strings.has_prefix(file_name(row[at:]), name) {
		// The loader looks for the short name, which is a link to this file.
		short := strings.concatenate({row[:0], row[at:]}, context.temp_allocator)
		if so := strings.index(short, ".so."); so >= 0 do if dot := strings.index_byte(short[so + 4:], '.'); dot >= 0 && os.exists(short[:so + 4 + dot]) do return short[:so + 4 + dot]
		return short
	}
	return ""
}

memory_in_use :: proc() -> u64 {
	text, err := os.read_entire_file("/proc/self/statm", context.temp_allocator)
	if err != nil do return 0
	words := strings.fields(string(text), context.temp_allocator)
	if len(words) < 3 do return 0
	pages, _ := strconv.parse_u64(words[1], 10)
	shared, _ := strconv.parse_u64(words[2], 10)
	return (pages - min(pages, shared)) * u64(posix.sysconf(._PAGESIZE))
}
