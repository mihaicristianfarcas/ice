package ice

import "core:c/libc"
import "core:fmt"
import "core:math"
import "core:strings"
import "core:unicode/utf8"
import "core:time/datetime"

// Every size, time, name and reason a person reads comes from here, word for word like IceKit's PlainWords. What these
// return lives until the end of the frame.

OS_NAME :: "macOS" when ODIN_OS == .Darwin else "Windows" when ODIN_OS == .Windows else "Linux"
THIS_COMPUTER :: "this Mac" when ODIN_OS == .Darwin else "this computer"

words_bytes :: proc(n: u64) -> string {
	v := f64(n)
	switch {
	case n < 1_000: return fmt.tprintf("%d bytes", n)
	case n < 1_000_000: return fmt.tprintf("%s KB", words_short(v / 1e3))
	case n < 1_000_000_000: return fmt.tprintf("%s MB", words_short(v / 1e6))
	case n < 1_000_000_000_000: return fmt.tprintf("%s GB", words_short(v / 1e9))
	}
	return fmt.tprintf("%s TB", words_short(v / 1e12))
}

words_short :: proc(v: f64) -> string {
	if v >= 10 do return fmt.tprintf("%d", int(math.round(v)))
	tenths := int(math.round(v * 10))
	return tenths % 10 == 0 ? fmt.tprintf("%d", tenths / 10) : fmt.tprintf("%d.%d", tenths / 10, tenths % 10)
}

// For the ends of a line, where space is short.
words_short_duration :: proc(s: f64) -> string {
	switch {
	case s < 0.00095: return fmt.tprintf("%s ms", words_short(max(0, s) * 1_000))
	case s < 1: return fmt.tprintf("%d ms", int(math.round(s * 1_000)))
	case s < 60: return fmt.tprintf("%s s", words_short(s))
	case s < 3_600: return fmt.tprintf("%d min", int(s / 60))
	}
	return fmt.tprintf("%s h", words_short(s / 3_600))
}

words_duration :: proc(s: f64) -> string {
	switch {
	case s < 0.00095: return "less than a millisecond"
	case s < 1: return words_count(int(math.round(s * 1_000)), "millisecond")
	case s < 60:
		v := words_short(s)
		return v == "1" ? "1 second" : fmt.tprintf("%s seconds", v)
	case s < 3_600: return words_count(int(s / 60), "minute")
	}
	v := words_short(s / 3_600)
	return v == "1" ? "1 hour" : fmt.tprintf("%s hours", v)
}

words_count :: proc(n: int, noun: string, plural := "") -> string {
	if n == 1 do return fmt.tprintf("1 %s", noun)
	return plural != "" ? fmt.tprintf("%s %s", words_number(n), plural) : fmt.tprintf("%s %ss", words_number(n), noun)
}

words_number :: proc(n: int) -> string {
	if abs(n) < 1_000 do return fmt.tprintf("%d", n)
	return fmt.tprintf("%s,%03d", words_number(n / 1_000), abs(n) % 1_000)
}

local_time :: proc(m: Moment) -> libc.tm {
	t := libc.time_t(m)
	p := libc.localtime(&t)
	return p == nil ? {} : p^
}

@(private = "file", rodata)
DAYS := [7]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}
@(private = "file", rodata)
MONTHS := [12]string{"January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"}

words_clock :: proc(m: Moment, seconds := true) -> string {
	t := local_time(m)
	return seconds ? fmt.tprintf("%02d:%02d:%02d", t.tm_hour, t.tm_min, t.tm_sec) : fmt.tprintf("%02d:%02d", t.tm_hour, t.tm_min)
}

words_day :: proc(m: Moment) -> string { return DAYS[clamp(local_time(m).tm_wday, 0, 6)] }

is_same_day :: proc(a, b: Moment) -> bool {
	x, y := local_time(a), local_time(b)
	return x.tm_yday == y.tm_yday && x.tm_year == y.tm_year
}

// A clock time, with the day in front once it isn't today any more.
words_moment :: proc(m, now: Moment) -> string {
	if is_same_day(m, now) do return words_clock(m)
	return fmt.tprintf("%s %s", DAYS[clamp(local_time(m).tm_wday, 0, 6)][:3], words_clock(m))
}

words_start :: proc(m, now: Moment) -> string {
	if is_same_day(m, now) do return words_clock(m, false)
	t := local_time(m)
	// A week later it is the same day again.
	if now - m < 6 * 86_400 do return fmt.tprintf("%s %s", DAYS[clamp(t.tm_wday, 0, 6)], words_clock(m, false))
	return fmt.tprintf("%d %s, %s", t.tm_mday, MONTHS[clamp(t.tm_mon, 0, 11)], words_clock(m, false))
}

// The name of a marked moment.
words_mark :: proc(m: Moment) -> string { t := local_time(m); return fmt.tprintf("%d %s, %s", t.tm_mday, MONTHS[clamp(t.tm_mon, 0, 11)], words_clock(m, false)) }

// For the name of a file.
words_date :: proc(m: Moment) -> string { t := local_time(m); return fmt.tprintf("%d-%02d-%02d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday) }
// The same moment for every reader: "2027-01-15T09:00:00+01:00". `Z` at the end stands for no difference to UTC.
words_iso :: proc(m: Moment, is_utc := false) -> string {
	here := local_time(m)
	hours, seconds := i64(here.tm_hour), i64(here.tm_min) * 60 + i64(here.tm_sec)
	day, _ := datetime.components_to_ordinal(here.tm_year + 1_900, here.tm_mon + 1, here.tm_mday)
	ahead := i64(day - DAY_OF_1970) * 86_400 + hours * 3_600 + seconds - i64(math.floor(m))
	if is_utc || ahead == 0 {
		date, _ := datetime.ordinal_to_date(datetime.Ordinal(i64(math.floor(m / 86_400))) + DAY_OF_1970)
		s := i64(math.floor(m)) %% 86_400
		return fmt.tprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", date.year, date.month, date.day, s / 3_600, s / 60 % 60, s % 60)
	}
	return fmt.tprintf("%04d-%02d-%02dT%s%s%02d:%02d", here.tm_year + 1_900, here.tm_mon + 1, here.tm_mday, words_clock(m), ahead < 0 ? "-" : "+", abs(ahead) / 3_600, abs(ahead) / 60 % 60)
}
DAY_OF_1970 :: datetime.Ordinal(719_163)

// Without the marks only a resolver needs: the closing dot, and ".local" on nearby devices.
words_host :: proc(name: string) -> string {
	name := name
	for len(name) > 1 && strings.has_suffix(name, ".") do name = name[:len(name) - 1]
	if len(name) > 6 && strings.equal_fold(name[len(name) - 6:], ".local") do name = name[:len(name) - 6]
	return name
}

// The beginning, and that it is one.
words_cut :: proc(s: string, length: int) -> string {
	n := 0
	for _, at in s {
		if n == length do return strings.concatenate({s[:at], "…"}, context.temp_allocator)
		n += 1
	}
	return s
}

words_capital :: proc(s: string) -> string {
	if s == "" || s[0] < 'a' || s[0] > 'z' do return s
	return fmt.tprintf("%c%s", s[0] - 32, s[1:])
}

// "at Google", but "on your local network" and "on this Mac".
words_placed :: proc(network: string) -> string {
	is_here := strings.has_prefix(network, "your ") || strings.has_prefix(network, "this ")
	return fmt.tprintf("%s %s", is_here ? "on" : "at", network)
}

words_port :: proc(port: u16, t: Transport) -> string {
	switch port {
	case 443: return t == .UDP ? "HTTP/3" : "HTTPS"
	case 80: return "HTTP"
	case 53: return "DNS"
	case 22: return "SSH"
	case 123: return "time"
	case 993, 143: return "mail"
	case 5223: return "push notifications"
	case 5353: return "Bonjour"
	case 3478: return "calls"
	}
	return ""
}

// What an app and a server agreed to speak.
words_language :: proc(alpn: string) -> string {
	switch alpn {
	case "h2": return "HTTP/2"
	case "h3": return "HTTP/3"
	case "http/1.1": return "HTTP/1.1"
	}
	return alpn
}

// Who made a program, as far as somebody vouches for it.
words_maker :: proc(p: ^Program) -> string {
	s := p.signer
	switch s.kind {
	case .System:
		when ODIN_OS == .Darwin do return "Apple"
		else when ODIN_OS == .Windows do return "Microsoft"
		else do return s.id != "" ? fmt.tprintf("The package %s", s.id) : "The system"
	case .Developer: return s.team == "" ? "A verified developer" : fmt.tprintf(ODIN_OS == .Darwin ? "A verified developer (team %s)" : "%s, a verified developer", s.team)
	case .Ad_Hoc: return ODIN_OS == .Linux ? fmt.tprintf("Unknown. The package %s brought another file", s.id) : "No verified developer"
	case .Nobody: return ODIN_OS == .Linux ? "Unknown, no package has it" : "Unknown, it isn’t signed"
	case .Unknown:
	}
	return "Not checked"
}

words_reason :: proc(f: Flag) -> string {
	switch f {
	case .Odd_Place: return "Runs from an odd place"
	case .On_Schedule: return "Calls on a fixed schedule"
	case .Sent_More: return "Sent far more than it got"
	case .Not_Encrypted: return "Not encrypted"
	case .Bare_Address: return "Went to a bare address"
	case .Unusual_Port: return "Unusual port"
	case .Unsigned: return ODIN_OS == .Linux ? "Not from a package" : "Not signed by anyone"
	case .Ad_Hoc: return ODIN_OS == .Linux ? "Changed since it was installed" : "No verified developer"
	case .First_Time: return "First time here"
	case .Tracker: return "Known tracker"
	case .Harmful: return "Known to be harmful"
	case .Rule_Matched: return "Matched your rule"
	case .Secret_Sent: return "Sent a secret"
	case .Private_Lookups: return "Hides its lookups"
	case .Lookup_Tunnel: return "May hide data in lookups"
	case .Odd_Name: return "Name looks random"
	case .File_Changed: return "Changed since you trusted it"
	case .Odd_Greeting: return "Connects like a known tool"
	case .Odd_Certificate: return "Odd certificate"
	case .Downloaded: return "Downloaded from the internet"
	case .Just_Made: return "Brand new on " + THIS_COMPUTER
	case .Hidden_Name: return "Tracker behind another name"
	case .Around_VPN: return "Went around your VPN"
	case .Injected: return "Changed while running"
	}
	return ""
}

// One sentence that says what was seen and what it usually means. `title` is the finding's own, because two kinds stand for
// more than one thing.
words_explanation :: proc(f: Flag, app: string, title := "") -> string {
	switch f {
	case .Odd_Place: return fmt.tprintf("%s runs from a folder where programs don’t normally live.", app)
	case .On_Schedule: return fmt.tprintf("%s connects at very regular intervals. Sync does this, and so do programs that wait for orders.", app)
	case .Sent_More: return fmt.tprintf("%s sent much more than it received. Uploads and backups look like this.", app)
	case .Not_Encrypted: return "Anyone on the way could read or change this."
	case .Bare_Address: return fmt.tprintf("%s went straight to an address without looking up a name first. Calls and games do this, and so does malware.", app)
	case .Unusual_Port: return "Most apps don’t use this port."
	case .Unsigned:
		when ODIN_OS == .Linux do return fmt.tprintf("%s isn’t part of an installed package, so there’s no way to tell who made it. That’s normal for tools you build yourself.", app)
		else do return fmt.tprintf("%s isn’t signed, so there’s no way to tell who made it.", app)
	case .Ad_Hoc:
		when ODIN_OS == .Linux do return fmt.tprintf("The file for %s is not the one its package brought.", app)
		else do return fmt.tprintf("%s has no verified developer. That’s normal for tools you build yourself%s.", app, ODIN_OS == .Darwin ? " or install with Homebrew" : "")
	case .First_Time: return fmt.tprintf("%s hasn’t gone here before.", app)
	case .Tracker: return "This server is on a list of trackers."
	case .Harmful: return "This server is on a list of harmful sites."
	case .Rule_Matched: return "One of your rules decided this."
	case .Secret_Sent: return "Something that looks like a password or a key left " + THIS_COMPUTER + " here."
	case .Private_Lookups: return fmt.tprintf("%s looks names up privately, so nothing on " + THIS_COMPUTER + " or your network sees which ones.", app)
	case .Lookup_Tunnel: return "The name is unusually long or looks scrambled. Names like this can carry data out, but some ordinary services use them too."
	case .Odd_Name: return "The name looks made up by a program, not a person. Some ad networks do this, and so does malware."
	case .File_Changed: return fmt.tprintf("The file for %s is not the one you trusted.", app)
	case .Odd_Greeting: return fmt.tprintf("%s opens encrypted connections in an unusual way.", app)
	case .Odd_Certificate:
		if strings.has_prefix(title, "Self-signed") do return "The server vouches for itself. Nobody else confirms who it is."
		if strings.has_prefix(title, "Expired") do return "The server’s certificate isn’t valid today."
		return "The server’s certificate is only days old. New sites look like this, and so do fake ones."
	case .Downloaded: return fmt.tprintf("%s was downloaded from the internet.", app)
	case .Just_Made: return fmt.tprintf("%s appeared on " + THIS_COMPUTER + " only minutes before it went online.", app)
	case .Hidden_Name: return "The name looks like part of the site, but it leads to a tracker."
	case .Around_VPN: return "Your VPN is on, but this went outside it."
	case .Injected:
		if title == FILE_IS_GONE do return fmt.tprintf("The file that %s was started from isn’t there any more. Updates do this, and so does malware.", app)
		return fmt.tprintf("Something was added or attached to %s while it ran. Developer tools do this, and so does malware.", app)
	}
	return ""
}

// Names come from strangers. One can carry control characters, or marks that turn the text around, take no room, or say
// something to a program that nobody sees. `keeps_lines`: a line break and a tab stay.
visible :: proc(s: string, limit: int, allocator := context.temp_allocator, keeps_lines := false) -> string {
	b := strings.builder_make(allocator)
	n := 0
	for r in s {
		if n >= limit do break
		r := r
		switch r {
		case '\n', '\t': if !keeps_lines do continue
		case 0x2028, 0x2029: if !keeps_lines do continue; r = '\n'
		case 0 ..< 0x09, 0x0b ..< 0x20, 0x7f ..< 0xa0, 0xad, 0x34f, 0x600 ..= 0x605, 0x61c, 0x6dd, 0x70f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b ..= 0x180f, 0x200b ..= 0x200f, 0x202a ..= 0x202e, 0x2060 ..= 0x206f, 0x3164, 0xe000 ..= 0xf8ff, 0xfe00 ..= 0xfe0f, 0xfeff, 0xffa0, 0xfff0 ..= 0xfffb, 0xfffd, 0x1bca0 ..= 0x1bca3, 0x1d173 ..= 0x1d17a, 0xe0000 ..= 0x10ffff: continue
		}
		strings.write_rune(&b, r)
		n += 1
	}
	return strings.to_string(b)
}

// All of it, with a mark in place of what isn't a letter. Whatever Ice keeps as text has gone through this.
valid_text :: proc(bytes: []u8, allocator := context.allocator) -> string {
	if utf8.valid_string(string(bytes)) do return strings.clone(string(bytes), allocator)
	b := strings.builder_make(0, len(bytes) + 16, allocator)
	for r in string(bytes) do strings.write_rune(&b, r)
	return strings.to_string(b)
}

// Passwords are typed on command lines. What follows a word that names a secret is left out.
hide_secrets :: proc(command: string, allocator := context.temp_allocator) -> string {
	b := strings.builder_make(allocator)
	hides_next := false
	rest := command
	for word in strings.split_iterator(&rest, " ") {
		if strings.builder_len(b) > 0 do strings.write_byte(&b, ' ')
		if hides_next {
			strings.write_string(&b, "(hidden)")
			hides_next = false
			continue
		}
		lower := strings.to_lower(word, context.temp_allocator)
		is_secret := false
		for s in ([?]string{"password", "passwd", "secret", "token", "api-key", "api_key", "apikey", "authorization", "bearer", "credential"}) {
			if strings.contains(lower, s) do is_secret = true
		}
		at_equals, at_scheme := strings.index_byte(word, '='), strings.index(word, "://")
		at_sign := strings.index_byte(word, '@')
		switch {
		case is_secret && at_equals >= 0:
			strings.write_string(&b, word[:at_equals + 1])
			strings.write_string(&b, "(hidden)")
		case at_scheme >= 0 && at_sign > at_scheme:
			strings.write_string(&b, word[:at_scheme + 3])
			strings.write_string(&b, "(hidden)")
			strings.write_string(&b, word[at_sign:])
		case:
			strings.write_string(&b, word)
			hides_next = is_secret && (strings.has_prefix(word, "-") || strings.has_suffix(word, ":") || lower == "bearer")
		}
	}
	return strings.to_string(b)
}

country_name :: proc(code: string) -> string {
	if len(code) != 2 do return ""
	rest := COUNTRIES
	for entry in strings.split_iterator(&rest, ";") do if entry[:2] == code do return entry[2:]
	return ""
}

@(private = "file")
COUNTRIES :: "ADAndorra;AEUnited Arab Emirates;AFAfghanistan;AGAntigua & Barbuda;AIAnguilla;ALAlbania;AMArmenia;AOAngola;AQAntarctica;ARArgentina;ASAmerican Samoa;ATAustria;AUAustralia;AWAruba;AXÅland Islands;AZAzerbaijan;BABosnia & Herzegovina;BBBarbados;BDBangladesh;BEBelgium;BFBurkina Faso;BGBulgaria;BHBahrain;BIBurundi;BJBenin;BLSt. Barthélemy;BMBermuda;BNBrunei;BOBolivia;BQCaribbean Netherlands;BRBrazil;BSBahamas;BTBhutan;BWBotswana;BYBelarus;BZBelize;CACanada;CDCongo - Kinshasa;CFCentral African Republic;CGCongo - Brazzaville;CHSwitzerland;CICôte d’Ivoire;CKCook Islands;CLChile;CMCameroon;CNChina;COColombia;CRCosta Rica;CUCuba;CVCape Verde;CWCuraçao;CYCyprus;CZCzechia;DEGermany;DJDjibouti;DKDenmark;DMDominica;DODominican Republic;DZAlgeria;ECEcuador;EEEstonia;EGEgypt;EREritrea;ESSpain;ETEthiopia;EUEuropean Union;FIFinland;FJFiji;FKFalkland Islands;FMMicronesia;FOFaroe Islands;FRFrance;GAGabon;GBUnited Kingdom;GDGrenada;GEGeorgia;GFFrench Guiana;GGGuernsey;GHGhana;GIGibraltar;GLGreenland;GMGambia;GNGuinea;GPGuadeloupe;GQEquatorial Guinea;GRGreece;GTGuatemala;GUGuam;GWGuinea-Bissau;GYGuyana;HKHong Kong;HNHonduras;HRCroatia;HTHaiti;HUHungary;IDIndonesia;IEIreland;ILIsrael;IMIsle of Man;INIndia;IOBritish Indian Ocean Territory;IQIraq;IRIran;ISIceland;ITItaly;JEJersey;JMJamaica;JOJordan;JPJapan;KEKenya;KGKyrgyzstan;KHCambodia;KIKiribati;KMComoros;KNSt. Kitts & Nevis;KPNorth Korea;KRSouth Korea;KWKuwait;KYCayman Islands;KZKazakhstan;LALaos;LBLebanon;LCSt. Lucia;LILiechtenstein;LKSri Lanka;LRLiberia;LSLesotho;LTLithuania;LULuxembourg;LVLatvia;LYLibya;MAMorocco;MCMonaco;MDMoldova;MEMontenegro;MFSt. Martin;MGMadagascar;MHMarshall Islands;MKNorth Macedonia;MLMali;MMMyanmar;MNMongolia;MOMacao;MPNorthern Mariana Islands;MQMartinique;MRMauritania;MSMontserrat;MTMalta;MUMauritius;MVMaldives;MWMalawi;MXMexico;MYMalaysia;MZMozambique;NANamibia;NCNew Caledonia;NENiger;NFNorfolk Island;NGNigeria;NINicaragua;NLNetherlands;NONorway;NPNepal;NRNauru;NUNiue;NZNew Zealand;OMOman;PAPanama;PEPeru;PFFrench Polynesia;PGPapua New Guinea;PHPhilippines;PKPakistan;PLPoland;PMSt. Pierre & Miquelon;PRPuerto Rico;PSPalestinian Territories;PTPortugal;PWPalau;PYParaguay;QAQatar;RERéunion;RORomania;RSSerbia;RURussia;RWRwanda;SASaudi Arabia;SBSolomon Islands;SCSeychelles;SDSudan;SESweden;SGSingapore;SHSt. Helena;SISlovenia;SKSlovakia;SLSierra Leone;SMSan Marino;SNSenegal;SOSomalia;SRSuriname;SSSouth Sudan;STSão Tomé & Príncipe;SVEl Salvador;SXSint Maarten;SYSyria;SZEswatini;TCTurks & Caicos Islands;TDChad;TGTogo;THThailand;TJTajikistan;TKTokelau;TLTimor-Leste;TMTurkmenistan;TNTunisia;TOTonga;TRTürkiye;TTTrinidad & Tobago;TVTuvalu;TWTaiwan;TZTanzania;UAUkraine;UGUganda;USUnited States;UYUruguay;UZUzbekistan;VAVatican City;VCSt. Vincent & Grenadines;VEVenezuela;VGBritish Virgin Islands;VIU.S. Virgin Islands;VNVietnam;VUVanuatu;WFWallis & Futuna;WSSamoa;XKKosovo;YEYemen;YTMayotte;ZASouth Africa;ZMZambia;ZWZimbabwe"
