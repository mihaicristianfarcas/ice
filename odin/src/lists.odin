package ice

import "core:slice"
import "core:strings"

// Sites that are known for something: the lists Ice comes with, and the ones the reader brings.

LIST_NAMES := [List_Kind]string{
	.Trackers  = "Trackers & Analytics",
	.Telemetry = "App Telemetry & Crash Reporters",
	.Ads       = "Ad Networks",
	.Harmful   = "Malware, Phishing & C2",
	.Own       = "Custom Imported Lists",
}

// Which list a site is on, itself or as a part of a listed one. `site` is the entry, and lives until the end of the call from
// outside. Harmful always wins. After that the whole name counts before what it belongs to, and the reader's own lists before
// Ice's. `own` is sorted, as `list_read` leaves it.
list_match :: proc(host: string, own: []string = nil) -> (kind: List_Kind, site: string, ok: bool) {
	if len(host) > LIST_NAME_LONGEST + 2 do return
	name := strings.to_lower(strings.trim(host, ". \t\r\n"), context.temp_allocator)
	for rest := name; rest != ""; {
		listed, is_listed := slice.binary_search_by(LISTED[:], rest, proc(l: Listed, name: string) -> slice.Ordering { return slice.Ordering(strings.compare(l.site, name)) })
		is_own := false
		if len(own) > 0 do _, is_own = slice.binary_search(own, rest)
		switch {
		case is_listed && LISTED[listed].kind == .Harmful: return .Harmful, rest, true
		case is_own && !(ok && kind == .Own): kind, site, ok = .Own, rest, true
		case is_listed && !ok: kind, site, ok = LISTED[listed].kind, rest, true
		}
		if ok && len(rest) == len(name) do return
		dot := strings.index_byte(rest, '.')
		rest = rest[dot + 1:]
		if dot < 0 || strings.index_byte(rest, '.') < 0 do return
	}
	return
}

list_count :: proc(kind: List_Kind, own: []string) -> (n: int) {
	if kind == .Own do return len(own)
	for l in LISTED do if l.kind == kind do n += 1
	return
}

LIST_NAME_LONGEST :: 253
// A policy goes to the service in one message, so all of the reader's lists have to fit into one.
LIST_SITES_MAX :: 500_000
LIST_LETTERS_MAX :: 16 * 1024 * 1024

// Reads a list somebody brings: a hosts file ("0.0.0.0 tracker.example"), rules for an ad blocker ("||tracker.example^"), or
// one site on each line. What comes back is sorted, each once, and the caller's. `list_join` puts it to the others, and says
// what had no room.
//
// Lists run to hundreds of thousands of lines, which takes a moment. Not on the main thread.
list_read :: proc(text: string, allocator := context.allocator) -> []string {
	lower := make([]u8, len(text))
	defer delete(lower)
	for i in 0 ..< len(text) do lower[i] = text[i] >= 'A' && text[i] <= 'Z' ? text[i] + 32 : text[i]
	found: [dynamic]string
	defer delete(found)
	rest := string(lower)
	for len(rest) > 0 {
		end := strings.index_any(rest, "\n\v\f\r")
		line := end < 0 ? rest : rest[:end]
		rest = end < 0 ? "" : rest[end + 1:]
		if name := list_line(line); is_site_name(name) && name != "localhost.localdomain" do append(&found, name)
	}
	slice.sort(found[:])
	sites := slice.unique(found[:])
	for &s in sites do s = strings.clone(s, allocator)
	return slice.clone(sites, allocator)
}

list_free :: proc(sites: []string) {
	for s in sites do delete(s)
	delete(sites)
}

// `have` and the new ones, both as `list_read` leaves them. The caller owns all of it, and still has the two others. `fresh`:
// how many are new. `dropped`: how many had no room any more.
list_join :: proc(have, more: []string, allocator := context.allocator) -> (sites: []string, fresh, dropped: int) {
	all := make([dynamic]string, 0, min(len(have) + len(more), LIST_SITES_MAX), allocator)
	letters := 0
	for s in have do letters += len(s)
	for old, new := 0, 0; old < len(have) || new < len(more); {
		is_new := old >= len(have) || new < len(more) && more[new] < have[old]
		name := is_new ? more[new] : have[old]
		if is_new do new += 1
		else do old += 1
		if len(all) > 0 && all[len(all) - 1] == name do continue
		if is_new {
			if len(have) + fresh >= LIST_SITES_MAX || letters + len(name) > LIST_LETTERS_MAX { dropped += 1; continue }
			fresh += 1
			letters += len(name)
		}
		append(&all, strings.clone(name, allocator))
	}
	shrink(&all)
	return all[:], fresh, dropped
}

// The site a line is about, or "".
@(private = "file")
list_line :: proc(line: string) -> string {
	is_space :: proc(r: rune) -> bool { return r <= ' ' }
	line := strings.trim_left_proc(line, is_space)
	if strings.has_prefix(line, "//") || strings.has_prefix(line, "!") do return ""
	// Whatever follows a # is a comment.
	if at := strings.index_byte(line, '#'); at >= 0 do line = line[:at]
	line = strings.trim_right_proc(line, is_space)
	end := strings.index_proc(line, is_space)
	first := end < 0 ? line : line[:end]
	if strings.has_prefix(first, "||") {
		site := first[2:]
		if at := strings.index_any(site, "^/$"); at >= 0 do site = site[:at]
		return site
	}
	if end < 0 do return first
	switch first {
	case "0.0.0.0", "127.0.0.1", "::", "::1":
		second := strings.trim_left_proc(line[end:], is_space)
		if at := strings.index_proc(second, is_space); at >= 0 do second = second[:at]
		return second
	}
	return ""
}

@(private = "file")
is_site_name :: proc(name: string) -> bool {
	if name == "" || len(name) > LIST_NAME_LONGEST || name[0] == '.' || name[len(name) - 1] == '.' do return false
	has_dot := false
	for i in 0 ..< len(name) do switch name[i] {
	case '.': has_dot = true
	case '-', '0' ..= '9', 'a' ..= 'z':
	case: return false
	}
	return has_dot
}

@(private = "file")
Listed :: struct { site: string, kind: List_Kind }

// From ThreatIntelCatalog.swift, sorted by their bytes. A test looks after that.
@(private = "file", rodata)
LISTED := [?]Listed{
	{"2o7.net", .Trackers}, {"33across.com", .Ads}, {"ad-miner.com", .Harmful}, {"adcolony.com", .Ads},
	{"adeventtracker.spotify.com", .Telemetry}, {"adform.net", .Ads}, {"adjust.com", .Trackers}, {"adnxs.com", .Ads},
	{"adroll.com", .Ads}, {"ads-twitter.com", .Ads}, {"adsafeprotected.com", .Ads}, {"adservice.google.com", .Ads},
	{"adsrvr.org", .Ads}, {"adthrive.com", .Ads}, {"afminer.com", .Harmful}, {"agkn.com", .Trackers},
	{"amazon-adsystem.com", .Ads}, {"amplitude.com", .Trackers}, {"analytics.s3.amazonaws.com", .Trackers},
	{"analytics.tiktok.com", .Trackers}, {"analytics.twitter.com", .Trackers}, {"app-measurement.com", .Telemetry},
	{"applovin.com", .Ads}, {"appsflyer.com", .Trackers}, {"authedmine.com", .Harmful}, {"bat.bing.com", .Trackers},
	{"bidswitch.net", .Ads}, {"bizographics.com", .Trackers}, {"bluekai.com", .Trackers}, {"branch.io", .Trackers},
	{"braze.com", .Trackers}, {"browser-intake-datadoghq.com", .Telemetry}, {"browser.events.data.msn.com", .Telemetry},
	{"browsermine.com", .Harmful}, {"bugsnag.com", .Telemetry}, {"c.bing.com", .Trackers}, {"cafemedia.com", .Ads},
	{"casalemedia.com", .Ads}, {"cc-api-data.adobe.io", .Telemetry}, {"chartbeat.com", .Trackers}, {"chartbeat.net", .Trackers},
	{"chartboost.com", .Ads}, {"clarity.ms", .Trackers}, {"clevertap.com", .Trackers}, {"clicky.com", .Trackers},
	{"cnhv.co", .Harmful}, {"coin-hive.com", .Harmful}, {"coinerra.com", .Harmful}, {"coinhive.com", .Harmful},
	{"coinnebula.com", .Harmful}, {"collector.github.com", .Trackers}, {"contextweb.com", .Ads},
	{"crashlytics.com", .Telemetry}, {"crazyegg.com", .Trackers}, {"criteo.com", .Ads}, {"criteo.net", .Ads},
	{"crwdcntrl.net", .Trackers}, {"crypto-loot.com", .Harmful}, {"cryptoloot.pro", .Harmful}, {"ct.pinterest.com", .Trackers},
	{"datadoghq.com", .Telemetry}, {"datadoghq.eu", .Telemetry}, {"dc.applicationinsights.azure.com", .Telemetry},
	{"dc.services.visualstudio.com", .Telemetry}, {"demdex.net", .Trackers}, {"diagnostics.apple.com", .Telemetry},
	{"doubleclick.net", .Trackers}, {"doubleverify.com", .Ads}, {"eicar-c2.ice.invalid", .Harmful},
	{"ensighten.com", .Trackers}, {"events.data.microsoft.com", .Telemetry}, {"events.gfe.nvidia.com", .Telemetry},
	{"everesttech.net", .Trackers}, {"exelator.com", .Trackers}, {"fingerprintjs.com", .Trackers},
	{"firebaselogging-pa.googleapis.com", .Telemetry}, {"firebaselogging.googleapis.com", .Telemetry},
	{"flashtalking.com", .Ads}, {"flurry.com", .Trackers}, {"fpjs.io", .Trackers}, {"freewheel.tv", .Ads},
	{"fullstory.com", .Trackers}, {"fwmrm.net", .Ads}, {"fyber.com", .Ads}, {"gabo-receiver-service.spotify.com", .Telemetry},
	{"getclicky.com", .Trackers}, {"google-analytics.com", .Trackers}, {"googleadservices.com", .Ads},
	{"googlesyndication.com", .Ads}, {"googletagmanager.com", .Trackers}, {"gumgum.com", .Ads}, {"heap.io", .Trackers},
	{"heapanalytics.com", .Trackers}, {"hm.baidu.com", .Trackers}, {"honeycomb.io", .Telemetry}, {"hotjar.com", .Trackers},
	{"hs-analytics.net", .Trackers}, {"hs-scripts.com", .Trackers}, {"hsadspixel.net", .Trackers}, {"iasds01.com", .Ads},
	{"ichnaea.netflix.com", .Telemetry}, {"in.appcenter.ms", .Telemetry}, {"in.applicationinsights.azure.com", .Telemetry},
	{"incoming.telemetry.mozilla.org", .Telemetry}, {"indexww.com", .Ads}, {"inmobi.com", .Ads}, {"innovid.com", .Ads},
	{"inspectlet.com", .Trackers}, {"instabug.com", .Telemetry}, {"iphonesubmissions.apple.com", .Telemetry},
	{"ironsrc.com", .Ads}, {"jsecoin.com", .Harmful}, {"kissmetrics.com", .Trackers}, {"kochava.com", .Trackers},
	{"krxd.net", .Trackers}, {"leanplum.com", .Trackers}, {"lijit.com", .Ads}, {"liveramp.com", .Trackers},
	{"localytics.com", .Trackers}, {"log-ingestion.tiktokv.com", .Telemetry}, {"log.getdropbox.com", .Telemetry},
	{"log2.spotify.com", .Telemetry}, {"logrocket.com", .Trackers}, {"logrocket.io", .Trackers},
	{"logs.netflix.com", .Telemetry}, {"logservice.hicloud.com", .Telemetry}, {"lotame.com", .Trackers},
	{"luckyorange.com", .Trackers}, {"malware-test.ice.invalid", .Harmful}, {"marketo.net", .Trackers},
	{"matomo.cloud", .Trackers}, {"mc.yandex.ru", .Trackers}, {"media.net", .Ads}, {"mediavine.com", .Ads},
	{"metrics.data.hicloud.com", .Telemetry}, {"metrics.icloud.com", .Telemetry}, {"metrics.mozilla.com", .Telemetry},
	{"mgid.com", .Ads}, {"minemytraffic.com", .Harmful}, {"mixpanel.com", .Trackers}, {"mktoresp.com", .Trackers},
	{"moatads.com", .Ads}, {"mobile.events.data.microsoft.com", .Telemetry}, {"mon.tiktokv.com", .Telemetry},
	{"monerominer.rocks", .Harmful}, {"mopub.com", .Ads}, {"mouseflow.com", .Trackers}, {"mparticle.com", .Trackers},
	{"narrative.io", .Trackers}, {"nativo.com", .Ads}, {"newrelic.com", .Trackers}, {"nr-data.net", .Trackers},
	{"omtrdc.net", .Trackers}, {"openx.net", .Ads}, {"outbrain.com", .Ads}, {"pangle-global.com", .Ads},
	{"papoto.com", .Harmful}, {"pardot.com", .Trackers}, {"parsely.com", .Trackers}, {"perfectaudience.com", .Ads},
	{"permutive.app", .Trackers}, {"permutive.com", .Trackers}, {"pipe.aria.microsoft.com", .Telemetry},
	{"pixel.wp.com", .Trackers}, {"posthog.com", .Trackers}, {"ppoi.org", .Harmful}, {"projectpoi.com", .Harmful},
	{"pubmatic.com", .Ads}, {"pulsepoint.com", .Ads}, {"px.ads.linkedin.com", .Trackers}, {"quantserve.com", .Trackers},
	{"radarsubmissions.apple.com", .Telemetry}, {"raygun.com", .Telemetry}, {"raygun.io", .Telemetry}, {"revcontent.com", .Ads},
	{"rhythmone.com", .Ads}, {"rlcdn.com", .Trackers}, {"rollbar.com", .Telemetry}, {"rubiconproject.com", .Ads},
	{"rudderlabs.com", .Trackers}, {"sc-static.net", .Trackers}, {"scorecardresearch.com", .Trackers},
	{"searchbaron.com", .Harmful}, {"searchmarquis.com", .Harmful}, {"segment.com", .Trackers}, {"segment.io", .Trackers},
	{"self.events.data.microsoft.com", .Telemetry}, {"sentry.io", .Telemetry}, {"serving-sys.com", .Ads},
	{"settings-win.data.microsoft.com", .Telemetry}, {"sharethrough.com", .Ads}, {"singular.net", .Trackers},
	{"sizmek.com", .Ads}, {"smartadserver.com", .Ads}, {"smartlook.com", .Trackers}, {"snap.licdn.com", .Trackers},
	{"snowplowanalytics.com", .Trackers}, {"sonobi.com", .Ads}, {"sovrn.com", .Ads}, {"spotx.tv", .Ads},
	{"spotxchange.com", .Ads}, {"springserve.com", .Ads}, {"sstats.adobe.com", .Telemetry}, {"startappservice.com", .Ads},
	{"statcounter.com", .Trackers}, {"statdynamic.com", .Harmful}, {"stats.wp.com", .Trackers}, {"taboola.com", .Ads},
	{"tapad.com", .Trackers}, {"tapjoy.com", .Ads}, {"teads.tv", .Ads}, {"tealiumiq.com", .Trackers},
	{"telemetry.dropbox.com", .Telemetry}, {"telemetry.mozilla.org", .Telemetry}, {"telemetry.nvidia.com", .Telemetry},
	{"telemetry.slack.com", .Telemetry}, {"telemetry.vscode.dev", .Telemetry}, {"telemetry.zoom.us", .Telemetry},
	{"tenjin.com", .Trackers}, {"tiqcdn.com", .Trackers}, {"tr.snapchat.com", .Trackers}, {"tremorhub.com", .Ads},
	{"triplelift.com", .Ads}, {"unityads.unity3d.com", .Ads}, {"unrulymedia.com", .Ads},
	{"vortex-win.data.microsoft.com", .Telemetry}, {"vortex.data.microsoft.com", .Telemetry}, {"vungle.com", .Ads},
	{"watson.telemetry.microsoft.com", .Telemetry}, {"webmine.pro", .Harmful}, {"webminepool.com", .Harmful},
	{"woopra.com", .Trackers}, {"xp.apple.com", .Telemetry}, {"yieldmo.com", .Ads}, {"zemanta.com", .Ads},
	{"zergnet.com", .Ads},
}

lists_are_sorted :: proc() -> bool {
	for i in 1 ..< len(LISTED) do if LISTED[i - 1].site >= LISTED[i].site do return false
	return true
}
