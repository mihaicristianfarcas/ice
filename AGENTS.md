# Working on Ice

Ice watches the network of a Mac around the clock: a SwiftUI app, a root system extension, and a library both share. It has to be invisible while it does that, and nothing it shows may be wrong. These are the rules that keep it so. Read them before you change anything.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how it works, [docs/PERFORMANCE_AND_RELIABILITY.md](docs/PERFORMANCE_AND_RELIABILITY.md) for what was measured.

## Where things are

| Folder | What it is |
| :--- | :--- |
| `IceKit/` | The library. Everything that can be tested without a window or the system's filter lives here |
| `IceNetworkExtension/` | The extension. A thin layer between macOS and `IceKit`: it translates, it doesn't decide |
| `Ice/` | The app. `State/` holds what it knows, `Views/` what it shows, `Design/Theme.swift` every size, colour and duration |
| `Ice/Dev/` | Made-up traffic, only compiled into **Ice Dev** |
| `IceKit/Sources/ice-cli/` | The command line tool, and its server for AI agents (`ice-cli mcp`). A thin layer over `IceKit/Sources/IceKit/Agent/`, where questions are read and answers are made |
| `IceKit/Sources/make-networks/` | Writes `networks.bin` from the address lists in `IceKit/Data/` |
| `scripts/` | `install.sh` for this Mac, `release.sh` and `publish-download.sh` for everybody's, and `app-check/`, which puts the app's stores under load |
| `docs/`, `README.md` | The README is short and has pictures. What is longer goes to `docs/`: `GUIDE.md` for who uses Ice, `BUILDING.md` for who builds it, `FEATURES.md` for the long list. `docs/media` has the pictures, in light and dark |
| `CHANGELOG.md` | What each version brought, for its readers: one line for each point, newest version first. Settings shows it under “What’s new”, and `release.sh` puts the newest part into `latest.json`, where an older Ice shows it before it installs |
| `.github/` | The forms for issues and pull requests, and `checks.yml`, which runs the tests and builds Ice Dev. Feedback from the app and the website opens `feedback.yml`, and the app fills in its fields by name (`FeedbackLinks`), so its file name and those IDs stay as they are. An email is the other way, for those without an account |
| `site/` | The website, ice.mihaicristian.dev: plain files, put online with `npx wrangler deploy` in that folder. Its colours, sizes and words are the app's, so change both. Every number on it was measured, and its film shows made-up traffic. The start page says what the reader gets, never how Ice or the page was built or measured. How Ice works on the system, and what it can't do, is on `details.html`: change it together with what it describes, and with “Known limits” below. No names of other products for AI agents, only “AI agent”. “How it compares” is only on `details.html`: it says what the others do better, takes that from their makers’ own pages, and says when. Look there again before a release, and change the month. A new page goes into `sitemap.xml` too. In a screen reader a chosen stop is said once (`#spoken`), so nothing that counts on may be in a live region |

`Ice.xcodeproj` is generated. Change `project.yml`, then run `xcodegen generate`.

The icon is a line that goes through a slab of ice: black outside, missing inside. `Ice/AppIcon.icon` has it in layers, for Icon Composer. It is black on white, and white on black in the dark look. Look at the clear and tinted looks as well, a black mark vanishes there, so they get the white one. `IceMark` and `IceMarkNote` in the asset catalog are for the menu bar, drawn for 18 points with every level edge on a whole one. In the second the slab is an exclamation mark. The website has its own copies in `site/public/media`.

## What must never break

**The network goes on, whatever happens to Ice.**

- While Ice only watches (the default), no connection is dropped, paused or held back. `FlowFilter` promises this, and `FlowFilterTests` checks it. The one exception is HTTP/3 of what is read, for those who turned on **Read HTTP/3 as HTTP/2**.
- Nothing slow happens while a connection waits. Asking the kernel is fine. Files, hashes and signatures come after the answer (`ProcessProvenance.identify`, then `complete`).
- An app that Ice reads along with hears that it is connected when Ice has reached the server, and not before (`InspectedConnection.reach`). It may be trying IPv6 and IPv4 at once, and an early yes would keep it on the one that leads nowhere.
- A question to the reader ends by itself after 8 seconds, and the connection goes on.
- Nothing is held back without a time at which it is let go. Held bytes fill the app's send buffer, and after about 250 small writes the app can't send the rest. In `update(_:using:for:)` use `.any`: macOS 27 mixes up the two directions.
- An app that is closed, slow or crashed never holds up the extension.

**A rule can't be walked around.**

- While rules are enforced, the first bytes of a TCP connection stay with Ice until its name is known, however small the pieces they come in, also on port 53 (`OpenVerdict.lookBoth`). After a quarter of a second the held ones are let go, and the rules are still asked before the last piece leaves. So a server never gets a complete greeting for a blocked name. A question to a name server isn't a greeting and is never held.
- A Block and an Allow fail in opposite ways, so they find their app differently (`FirewallRuleEngine.isAbout`). A Block has to hold: the bundle ID is enough, whoever signed the app, or its signature under another name. The first version of signed rules asked for the signature here as well, and with it the helpers inside a blocked app, and an app that was updated while it ran, got through. An Allow has to be sure: bundle ID and signature, or the file where there is no signature. New rules get both from `FirewallRule.concern`.
- Anybody can write a team into a signature, so for an Allow `ProcessProvenance.checkedSigning` asks Apple's certificates, and makes sure that the file holds the code that runs. It is the only thing read from a file while a connection waits: about 30 ms the first time a program is seen, only when an Allow is about this very program, and kept by the hash of its code after that.
- What a program's file says holds only for the code that is in it. A program can put another file in its own place after it started: one that did so with a file of Apple's was "signed by Apple" until 0.1.2. So the hash of the running code has to be in the file (`FileFacts.isAbout`), or the file says nothing.
- A rule that names no app, site, address or port is one about everything. Nothing may make one by accident: some programs end before anybody can ask who they were.
- Dragging across a line cuts it, and that is a rule (`Cut`): this app and this place, one for each program of the app that went there. Where a rule wouldn’t do what the line shows, the line only trembles and a sentence says why: several places behind it, all of macOS, a program nobody could name. Rules are asked when a connection opens, so when one is open, the words say that it goes on.
- An address is compared as an address, never as text (`NetworkAddress`). `::ffff:127.0.0.1` and `127.0.0.1` are the same place.

**Only Ice talks to Ice.**

- XPC peers are checked by the system against a code requirement (`PeerIdentity`), on both sides. Never by process ID, and never by a bundle ID alone: anybody can write one into an Info.plist.
- `ProcessProvenance.isIce` decides whose traffic is Ice's own. It checks the signature of the running code.
- A Release build must not carry `get-task-allow`, or any program could attach to Ice and speak for it. `project.yml` turns it off, and `check-build.sh` refuses a build that has it.
- `team` in `IceIdentifiers`, `DEVELOPMENT_TEAM` in `project.yml` and the Mach service in `IceNetworkExtension/Info.plist` have to agree.

**What Ice saw stays private.**

- Everything on disk goes through `PrivateFile` or `FlowDatabase`: readable by its owner from the first byte on (0600).
- The key of Ice's certificate is in the data protection keychain (`CAKeychainStore`), where only programs with Ice's team and ID get to it. The extension has its copy in root's folder. A Keychain that doesn't answer isn't an empty one: taking it for that would make a new certificate, and the one macOS trusts would be worth nothing. The file from before 0.1.2 goes only after the Keychain has given the same key back. Ice Dev keeps a file, and never touches the Keychain.
- The metrics server listens on 127.0.0.1, is off by default, and answers only requests that name this Mac as their host. A web page can't read it.
- Nothing about traffic leaves the Mac. No request to look something up, no reports. Ice only goes online for itself when the reader wants a block list or a new version, and once a day to read `latest.json`. That request says nothing about the reader or their Mac, and Settings turns it off.
- Ice's own certificate is trusted for websites only, and macOS asks the reader for that itself. There is no way around the question on macOS 27, not even as root.
- The server's certificate is always checked by macOS before anything is sent to it. There is no way to skip that, and none may be added.

**Only a newer Ice takes the place of this one.**

- `UpdateManager` asks `latest.json` when the reader does, and once a day by itself, the first time a day after the first launch. Turning that off in Settings has to hold for good. The next look is a day after the last try, whatever came of it. Counting from the last answer asked without a pause on a Mac that was offline.
- What counts is the signature: Developer ID, Ice's team, app and extension each, checked in the image, in the copy, and once more right before it is put in place. The address, the size and the SHA-256 come first, but whoever gets hold of the server can change those.
- The new one waits in a hidden folder beside the old one, and `exchange` lets them change places in one step. There is no moment without an Ice in Applications. It opens again when this process has ended, which a pipe tells. The next launch takes the old one away.
- It installs only after a click. macOS closes every open connection when the extension is replaced, so the words beside the button say so.

**An agent may only ask.**

- `ice-cli` opens the record read-only (`FlowDatabase(reading:)`) and never creates one. Only `snapshot`, `pin` and `unpin` write, and none of them is a tool for agents. Don't add one that blocks, allows, silences or records: an agent reads names that strangers wrote, and one of them may ask for exactly that.
- It speaks over its own input and output. No port, no socket, no request to anybody.
- What was said on a connection stays out without `--contents`. With it, `hidingSecrets` takes out the kinds of secrets it knows. The way a program was started always goes through it, because passwords are typed there.
- Every text in an answer went through `.visible`: a name can carry control characters, or words that only a model sees.
- An ID in an answer has to open its connection. IDs aren't random: on one Mac 9,000 of 15,000 began with the same 13 characters, so `FlowDatabase.names` looks before it shortens one.
- An answer has a limit (200 rows, 12,000 characters per text), and says how many there are in all.
- A question that isn't understood is an error that says what would be right. Half of a question answered looks like the whole answer.
- The same question has the same answer everywhere: `LineBoard` and `Findings` count for the window, `ice-cli` and agents. An answer says when Ice isn't running, and from when on the record is complete.
- Settings only copies the setup. Ice never writes into the settings of another program.

**Setup only goes on when macOS has answered.**

- The first launch shows `SetupPage` instead of the list. `SetupStage` in `IceKit` turns what macOS and the extension said into one stage, and the page shows that. Nothing in it guesses: “Watching” means that the filter is on and the extension answers. An extension that answers without its filter sees nothing.
- That the filter is set up doesn't mean that macOS runs it, and macOS tells nobody when it doesn't. Only the extension knows (`filterActive`), so “Watching” waits for its word (`ExtensionCoordinator.isWatching`). macOS keeps in the filter's setting who signed Ice, and refuses one with another signature: a build of `install.sh` and a download are two. After 10 seconds without a filter Ice saves the setting again, once, and after 10 more it says that it misses connections (`SetupStage.notFiltering`), in the window and in `ice-cli`. A filter that somebody turned off stays off.
- An extension that answers isn't one that sees. While its filter is off or macOS doesn't start it, Ice looks for itself (`ExtensionCoordinator.isInCharge`, `IceStore.noteFilter`), and the window and `ice-cli` say that it misses connections. Until 0.1.2 only the connection to the extension counted: with the filter turned off nothing was seen at all, and the window said that open connections were.
- macOS sometimes fails to start the part that reads along, and doesn't try again: once on a new Mac, and each time the extension dies. `ReaderStart` decides what to do with every change macOS reports: again after 1, 5 and 30 seconds, then a sentence under its switch that says it can't. When somebody stops it in System Settings, the sentence says that, and `ice-cli` says that nothing is read (`ExtensionCoordinator.noteReading`). It is started once, and never while it runs: until 0.1.2 Ice saved the same setting three times in 35 ms at each launch.
- It must never appear for somebody who has Ice running, not even for a moment. Until macOS has said whether the filter is on, the window stays empty, and only for those who haven’t finished setup.
- macOS asks one thing at a time. `AlertNotificationManager.waits` holds the question about notifications back until setup is over.
- Opening at login and notifications are only changed by **Done** on the last page.
- Only one Ice runs at a time, the one opened last (`Launch`). Otherwise the one on the disk image and the one in Applications would share a record and sit in the menu bar twice.

**Removing Ice leaves nothing that acts.**

- `RemovalStep` has the order, and stops at the first thing that has to stay. The extension goes first: without the app, nobody could turn off what it still blocks. The app and its record go last, because Ice is needed to go on until then.
- What the extension keeps belongs to root, and macOS leaves it behind. So it deletes that itself (`forgetEverything`) before macOS is asked, and writes nothing more. If the password isn't given, the app sends its settings again, and everything is as it was.
- The rules stay in force until macOS has taken the extension out.
- macOS asks for the password before it looks whether there is an extension at all. So `ExtensionRemoval` asks for its properties first, which is free. Only a clear no counts as one: an extension that is forgotten goes on blocking.
- The record goes to the Trash, the certificate's key is deleted. After that Ice ends with `exit`, because quitting saves settings, and would bring back what was just taken away.

**A network changes the mode only within its bounds.**

- `NetworkTrust` decides, and only undoes what it did itself. It makes the mode stricter, never looser, and a mode the reader chose stands. An earlier version went to “Only watch” on every trusted network, and with it blocking would have ended without a word.
- Whoever blocks something on such a network wants it blocked at home too: `followRules` raises the mode that comes back.
- Trusted Wi-Fi networks are pinned to their router signature (`SCDynamicStore` `NetworkSignature`: router IP and hardware address), so another network with the same name isn't trusted, and trust works without the location permission. That one is only for showing the name of the network (`personal-information.location`, without which macOS never shows the question). Never use the address of the access point instead: it is sent in the clear for everybody near. Ice never asks where the Mac is, and never logs the name or an address of a network.

**Nothing gets lost without a word.**

- Ice works from its launch on (`Launch` in `IceApp.swift`), with or without a window. Nothing that has to run may depend on a view: after a login there may be none for days.
- Events that the app didn't confirm stay on disk in the extension.
- What was said on a connection leaves memory only after the database has it. So a write that fails has to throw.
- When the oldest connections had to go, `keptSince` says from when on the record is complete, and the window shows it.

**Only claim what Ice saw.** If it didn't see a handshake, the sentence says so. macOS doesn't say whether a connection came about: where nothing moved, Ice "tried to reach" it.

- A connection has one row. Three parts can see the same one: the filter, the part that reads along, and the scan that runs without the extension. Only one of them may report it (`FlowFilter.isReported`, `startFallbackMonitor`).
- When a connection opens, macOS often doesn't know its local address yet. Name no network until it does (`FlowFilter.learn`). Wi-Fi being on doesn't mean that anything goes through it.
- When macOS didn't count the bytes, say that, and not "nothing".
- HTTP/3 that Ice turned away, so that an app goes on over HTTP/2, isn't blocked: no rule did it, and nothing was kept from anybody. Its state is `.blocked` because macOS dropped it. So whatever counts or shows blocked connections asks `isBlocked`, never the state (`isSwitchedToHTTP2`).

## Staying invisible

- **Never poll.** Wait for an event, a callback, or the exact time something is due. The only beat is `IceStore.keepBeat`: once a second while somebody looks, every 5 seconds after something moved while nobody does, and not at all without the number in the menu bar. A fallback timer needs a comment that says why there is no event. Two places have none: how much other programs move without the extension (`LocalFallbackMonitor`), and Wi-Fi channels, which are changed by the clock on purpose.
- **Nothing runs for a window nobody can see.** `visibilityChanged` tells the extension, the local monitor and the explorer. After two minutes the day's history is let go of, and read again when the window is back.
- **Everything has a limit.** Every cache, queue, list, file and body. A server or an app on this Mac chooses the input, so assume it is as large and as odd as it can be. Use `RecentTable` for caches: emptying a full one makes every app slow at once.
- **The menu bar item never changes its width.** Not for longer numbers, not for a warning. Only the reader does, by turning the number off or on. Each redraw costs about 15 ms per screen, in a system process that no profile of Ice shows, so it is redrawn only when the text differs. macOS leaves the menu open when something in it is clicked, on top of what was asked for: whatever leads to a window goes through `openMain` or `goToSettings`, which close it first.
- **A notification is news.** `NoticeQueue` decides that, with the same rule as the exclamation mark (`PlainWords.isWorthALook`). The same finding comes back with every connection: told each time after a pause of 5 minutes, one ordinary day made 126 notifications. Told once a week, serious ones once a day, and what comes together in one, the same day made 16. Only serious ones make a sound. A click has to lead to what it was about, even when that has left memory (`Explorer.look`). The dev copy and the checks never ask macOS for permission by themselves.
- **The mark, the counts and the list agree.** The exclamation mark stands for everything in memory that is worth a look, and that can be hours old while the window shows five minutes. So the window and the menu count the same (`Findings`), and the list of it goes back as far as it has to (`Explorer.since`). It only ever reaches further back while it is open, and it leaves the reader's span alone. Anything that decides what is worth a look goes through `Blame`, notifications too. Parts of macOS that call Apple on a fixed schedule aren't worth one, and there the address decides (`IPIntelligenceClassifier.isApple`), because any program can claim a name.
- **What needs the reader stands first.** Apps and the sites of each are ordered by how urgent their warning is (`Line.urgency`), then by how much they moved, macOS too. While the question stays the same lines keep their places, and only what turned out to be worth a look goes to the top, once the pointer isn’t on a row (`LineBoard.arranged`). Blocked isn’t urgent: a rule has already dealt with it. Agents who ask for the most traffic get that.
- **Work happens off the main actor in one step,** and the result is published once, when it differs. The packet list and the connection list hold up to 20,000 rows: copying them has to be cheap (`SnifferPacketRow` is an object for that reason).
- **Freed memory doesn't go back to the system.** The allocator keeps empty pages, so the highest peak stays. Keep peaks low: write in portions, decode in portions, and don't let things wait in memory.

| Limit | Where |
| :--- | :--- |
| 1,500 connections in memory, older ones only while they talk | `LiveFlows` |
| 32 MB of what was said in memory. Written at once when 8 MB wait | `IceStore` |
| 25,000 connections and 2 GB on disk, hourly totals for 90 days | `IceStore`, `FlowDatabase.pruneFlows` |
| 20,000 packets or 256 MB in the packet list | `PacketSnifferStore` |
| 32 MB of bodies under way for all connections together | `BodyRoom` |
| 16 MB of events for a closed app, 8 batches unconfirmed | `EventSpool`, `EventDelivery` |
| 8 lines for an app in the list, 40 in a search. The last one stands for the rest | `LineBoard.Branching` |
| 100 findings waiting to be told, 1,000 remembered as told | `NoticeQueue` |
| 200 rows in an answer, 90 days in a question, 1 MB in a line from an agent | `Question`, `AgentServer` |

## Reading what others send

Parsers read bytes chosen by strangers, and some of them run as root.

- Check a length before using it. Use `&+`, `.magnitude` and `Int(exactly:)` where the input can choose the number: `abs(Int64.min)` once stopped the app.
- Every loop has to move forward on every kind of input. A single `=` in a filter once froze the packets window.
- A new parser gets an entry in `FuzzTests`.

## Style

- Swift 6 mode. The app is `MainActor` by default, `IceKit` is not. Use value types, `Mutex` and structured tasks. An `@unchecked Sendable` needs a sentence about what protects it.
- Comments say why, in plain sentences. Tests are named by what they promise: `@Test("A blocked name is found however the app cuts its first bytes")`.
- Interface: at most 4 text sizes, 3 weights, 4 spaces, 3 corner radii, 3 durations, 1 accent and 3 status colours, all in `Theme.swift`. Sentence case, plain words, typographic apostrophes. No middots, anywhere and ever (`WordingTests` looks for them), and no arrows, small caps or cards in cards. A control in a box has the same space above it as beside it. In Settings `settingRows()` sees to that, and a sheet needs its own, because it doesn’t inherit one. A menu there is a `Choice` and a field an `Entry`: macOS draws the plain ones without a box, and 3.5 points further in than a button. What stands under a box is on the right. Words under a graph begin where its longest bar can end, and `near` after that (`LineGeometry.traceLabels`). Nothing jumps while something loads or somebody types. A button at work keeps its place (`working(_:)`), a row without one is 4 points lower. Reduced motion means fades only. Everything that scrolls uses `softEdges()`, and `pageMargins(width:)` for its inside: with a mouse, macOS keeps a scroll bar there that makes the inside narrower, and lines would end before their heading. A Mac with a trackpad never shows that, the virtual one always does.
- Data that was sent or received goes through `ReadableText`, so it is always laid out.

## Motion

What changes moves there, so nobody has to find out what is different. It stays quiet, and it stays cheap.

- **What changes every second is animated by the system, or not at all.** SwiftUI works out every frame of its own animations in this process, up to 120 a second. Eight lines animated that way took 27% of a core, eight rolling numbers 40%. `MovingBars` hands both ends to Core Animation, at 60 frames at most, and costs Ice nothing extra. The window server pays for it, about 4% of a core while the window can be seen. Amounts that count on just change.
- What changes now and then uses the three pieces in `Theme.swift`. `.transition(.appear)` for something new, with `.settles(on:)` on what is around it, so that it makes room. `.renewed(on:)` for words that are replaced. `.rolls(_:)` for a count.
- Old words are gone at once and new ones fade in. Two things to read never stand on one spot, not even for a moment.
- Everything can be interrupted. A line on its way home turns around when it is pressed, and when another one is opened it lands while that one leaves (`Explorer.drawn`). A page is let go of when its motion has really ended (`.removed`), or the line jumps the last few points.
- What travels takes its highlight and its clicks along (`TravellingGround`, `Travelling`, `TurnAround`). For the pointer, a plain `offset` is at its end as soon as it starts to move. Act on the press: until the button comes up, the line is somewhere else.
- Bars move with the time they stand for. `BarAxis` knows whether time moved on or the question changed. In the second case nothing turns into anything else.
- **The graph goes on evenly, it never steps.** In five minutes a bar is 3.3 seconds and 5.5 points wide, so a graph that moves only when the next bar is there lurches every 3 seconds. While a bar stands for a minute or less, `BarsView` moves as one layer, at 15 frames a second (`BarAxis.drift`, `Theme.driftRate`). Where it is follows from the time alone, so it can begin anew without a jump. With and without it, Ice and the window server took the same.
- **A cut is the one thing that the app draws itself, frame by frame** (`Cutter`). It may, because it lasts half a second after the hand let go. `CutLayer` asks for no frame before or after. A cut line stays away, and its old bars stay pale. Menus and VoiceOver have **Block** and **Allow again** for those who can’t drag.
- **A list has one highlight, and it goes to the row.** `.highlighted()` goes around the rows, `RowButtonStyle` tells it where they are, and `Highlight` decides who has it: what is pressed, then the pointer, then the arrow keys. No row draws its own. It follows with `Theme.follow`, and rows that scroll under a resting pointer don’t take it.
- Whatever is opened fades in, requests, packets and recordings too, and what is around it makes room. A page that shows something else gets a new `.id`, or the new words are just there.
- What travels is one thing from start to end. A line straightens its curve on the way and takes its name along. Two copies that fade over each other, or a weight that changes half way, look like a fault.
- With reduced motion nothing travels. The menu bar item never moves, and neither do the packets of a recording.
- Both ends of a path need the same corners. A rectangle without a height has fewer, and its bar becomes a wedge on the way.
- A still picture doesn't show any of this. Film the window and look at the frames in between.

## Checking a change

```bash
cd IceKit
swift test                                                   # about 8 seconds
swift test -c release -Xswiftc -enable-testing               # the same, as it ships
ICE_FUZZ=20000 swift test -c release -Xswiftc -enable-testing --filter FuzzTests   # more damaged input
swift test --sanitize thread  --scratch-path /tmp/ice-tsan   # after touching locks, queues or tasks
swift test --sanitize address --scratch-path /tmp/ice-asan   # after touching pointers

cd .. && ./scripts/app-check/run.sh                          # the app's stores under load, about two minutes
./scripts/app-check/run.sh setup                             # one part: graph, setup, rules, updates, packets, connections, scan
```

`swift test` prints nothing at all when a test hangs. Run one suite at a time with `--filter` to find it. When the sanitizers print nothing, make sure that they ran. A time limit in a test has to hold on a busy Mac too: with a sanitizer, a pause of 20 ms can take a second, and the shared threads are all taken for half a minute. A program that a test starts has to outlive that. A test that needs a free port takes one outside the range that macOS gives out (`freePort`): one that was asked for and let go is somebody else’s a moment later, and the test waits for good. A program that a test built and started is left alone for a while: macOS still looks through it, and its `syspolicyd` crashes when the file goes away meanwhile.

Look at every change of the interface in **Ice Dev**. It has its own bundle ID and data folder, never talks to the extension, and runs next to the installed Ice:

```bash
xcodegen generate
xcodebuild -project Ice.xcodeproj -scheme "Ice Dev" -configuration Debug -derivedDataPath build build
```

It shows made-up traffic, and empties its record each time it starts that way. The **Dev** menu switches to this Mac's own connections. `-demo-scenario worst` shows the longest names, `ask` a question, `burst` a night's worth at once, `empty` nothing. `-demo-capture <file>` adds a recording to the **Dev** menu. `-demo-setup start` begins with the setup page and plays what macOS would answer, any other `SetupStage` goes there by itself and stays. `-demo-removal certificate`, or another `RemovalStep`, refuses there the first time. Ice Dev removes nothing. `-demo-network hidden`, `denied`, `cable` or a name pretends to be on that network. `-demo-reading stopped` plays that somebody ended reading in System Settings. `-demo-update available`, `checking`, `downloading`, `ready`, `installing` or `uptodate` shows that state in Settings without touching the network. `-settings-height 1800` makes Settings so tall that a whole page is in one picture.

Measure before and after, always in Release. CPU alone hides a lot, so count wakeups, instructions and memory too, and look at the window open and closed.

## Everybody can read this

The repository is public, and so is its history: what was pushed once can’t be taken back.

- Only made-up names and addresses, in tests, documents, pictures and commit messages: `*.example`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, and hardware addresses that begin with `00:00:5e:00:53`. Early tests had the address of a real router in them.
- No path of somebody’s home folder, no record, no `.pcap` file. `TestData/` is ignored for that. `ICE_REPLAY=<a copy of ice.sqlite> swift test --filter replaysOwnRecord` tries the warnings on a record of your own.
- Ice is under the GPL-3.0. Code or data from somewhere else needs terms that fit, and a line in `THIRD_PARTY.md`.
- Push `main` and one tag by name. Never `--all`, `--mirror` or `--tags`.
- Somebody who found a way around a rule reports it privately (`SECURITY.md`). Fix it, release it, and only then write about it.

## Careful with the installed copy

The Ice in `/Applications` may be guarding the Mac you are working on.

- Don't run `scripts/install.sh`, start an extension, or change the system's filter settings unless you were asked to.
- Its data is in `~/Library/Application Support/Ice`. Don't write there. Never put real traffic, names of real connections or screenshots of them into the repository or a report.
- Raise `CURRENT_PROJECT_VERSION` in `project.yml` before an install. It is the only place with the build number: macOS replaces an extension only by a higher one, and the app looks for the extension under a name that ends in it. `check-build.sh` refuses a build where the two differ. After an install, make sure that they really talk: `log show --last 2m --predicate 'process == "Ice"' | grep bootstrap` stays empty.
- What can only be tested after an install: the extension itself, blocking a real connection, reading along with a real app, a live packet recording, the prompts for the certificate and for location. Most faults of the last round only showed there, so do it: with a test program of your own, with the window closed as well, and put every setting back.

## Releasing

Only when you were asked to. A download can't be taken back.

1. Raise `MARKETING_VERSION` and `CURRENT_PROJECT_VERSION` in `project.yml`, say what’s new in `CHANGELOG.md`, run every check above, and commit.
2. `./scripts/release.sh` builds, signs with Developer ID, has Apple look through it, and leaves `build/release/Ice.dmg` and `build/release/latest.json`. It takes a few minutes and installs nothing.
3. Try that file on a Mac that never had Ice, from the disk image to the first connection in the list. A virtual one will do: macOS 27 sets itself up in a virtual machine (`VZMacGuestProvisioningOptions`). The entitlements of a download have other names than those of `install.sh`, so a build that works here says nothing about it. Turn it on, trust the certificate, read a site, record packets, block an app, and restart. Put that Mac back to new before each try: macOS keeps an extension until one with a higher number comes, and would go on running the last build.
4. `./scripts/publish-download.sh` puts `Ice.dmg` and `latest.json` on download.ice.mihaicristian.dev. Then change the version in `site/public/index.html` and `details.html`, also in every Download button, and deploy the site.
5. Tag the commit `v` and the version, and push `main` and that tag by name.

The Developer ID certificate runs out on 1 February 2027. What was signed before stays good, the next release after that needs a new one.

## Data files

`Resources/networks.bin` says who runs an address. It is mapped, not loaded. After a new `ip2asn-v4.tsv.gz` or `ip2asn-v6.tsv.gz` in `IceKit/Data/`, write it again and run the tests:

```bash
cd IceKit && swift run -c release make-networks
```

The database is at `user_version` 2. A change to its tables needs a step in `FlowDatabase.init` that upgrades an older file in one transaction, and a test that starts from one.

## Known limits

- For some connections macOS reports 0 bytes at the end, and nothing before: when a program that uses Apple's networking quits in the same moment, and for incoming connections that last less than about a millisecond. Ice can't know the amount then, and says so (`isUncounted`). Its totals are too low by that much.
- An Allow from before 0.1.2 has no signature and goes by the bundle ID alone, which another program can claim, until somebody makes it anew.
- An app that was updated while it runs, and that Ice sees for the first time after that, isn't covered by an Allow until it is opened again: its file isn't the code that runs any more.
- What an app says over HTTP/3 can't be read along with. Only TCP comes through the part that reads. **Read HTTP/3 as HTTP/2** (`DeepInspectPolicy.fallbackHTTP3`, off by default) drops UDP to port 443 for what is read, so that those apps go on over TCP. This is the only thing Ice drops in “Only watch”.
- A rule that blocks a name for everybody stops its lookup as well. An app may then wait until the lookup runs out, instead of failing at once. A rule about one app and one site, such as a cut, lets macOS look the name up (`isSystemLookup`): it asks for all programs in one place, and with the question stopped nobody else got an answer for about a minute. So whoever runs that site’s name server can still be told something in the question itself. A rule that blocks a whole app stops its questions, because nothing of it may get out: another program that asks for the same name at that time waits up to half a minute and gets no answer.
- Names in QUIC are only checked while **Names in HTTP/3** is on, for an app that a rule keeps from a site (or for targeted apps/domains when **Read HTTP/3 as HTTP/2** is on).
- What was said on a connection that is still open stays in memory: at most 200 requests, with up to 256 KB of each body.
- If the app crashes while no window is open, up to 20 seconds of changes are lost.
- When the extension itself dies, or a newer Ice replaces it, macOS closes the connections that were open at that moment. When it is replaced, there is no filter for about a third of a second, and nothing is blocked. When it dies, macOS starts it again within 2 seconds, but its filter only after 5. Until then a program with plain sockets goes past Ice, also to what is blocked, and one with Apple's networking can't connect. Then both fail for about half a second, and the rules hold again. Only root or a crash can end the extension. Nothing of the kind happens when the app quits or crashes, and after a restart the rules hold from the first connection on. Measure such things with both kinds of networking: one of them alone made it look like half a second.
- When Ice is moved to the Trash, macOS 27.3 says that it removes the extension and doesn't: Finder names the app by an address that `sysextd` doesn't recognize. The extension goes on and still blocks, also after a restart. **Remove Ice** in Settings takes it along. Deleting it in System Settings works as well, with or without the app, but leaves the extension’s own folder behind, with the rules and the certificate’s key, for root only. `details.html`, the README and `docs/GUIDE.md` say so.
- **Disabled** beside Ice's proxy in System Settings only stops it, also when macOS has asked for the password: its setting stays on (`isEnabled` is still true). So at its next launch Ice can't know that it was meant to stay off, and starts it again. Its own switch, **Read encrypted connections**, holds for good. `details.html` says so.
- The link that opens the switch in System Settings isn't documented by Apple. The page also says where the switch is.
- A trusted network is known by its router's IP and hardware address. Somebody who was on it can copy both. One that was trusted before 0.1.2 goes by its name until it is trusted again.
- macOS doesn't say when somebody allows notifications again. Ice looks when it comes to the front, and otherwise at most once an hour, when there is something to tell.
- Without the extension, Ice sees only connections of the user's own programs, and bytes per program.
