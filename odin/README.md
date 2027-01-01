# Ice in Odin

Ice for macOS, Windows and Linux. It shows which apps are online, where each connection goes and what happened along the way, in the same pages, words, colours and motion as the Mac app in `Ice/`. That one stays as it is.

## Build and run

You need [Odin](https://odin-lang.org/docs/install) `dev-2026-11` and SDL 3.

| | |
| :--- | :--- |
| macOS | `brew install odin sdl3`, then `./build.sh` and `./build/ice` |
| Linux | SDL 3 and `clang` from your distribution, then `./build.sh` and `./build/ice` |
| Windows | Odin brings SDL. With the C++ build tools of Visual Studio: `.\build.ps1` and `.\build\ice.exe` |

`./build/ice --demo` shows made-up traffic and changes nothing on the computer. `./build/ice --help` lists the rest.

## What works where

Ice asks once whether a part of it may run in the background, as administrator. This service sees every connection of every user, also while the window is closed. Without it Ice asks the system for its list of connections, once a second while you look at it.

| | Linux | macOS | Windows |
| :--- | :--- | :--- | :--- |
| Every connection, with its program and how much moved | yes | looks every second | looks every second |
| Names behind addresses | yes | yes | yes, from Windows itself. Without the service with [Npcap](https://npcap.com) |
| Block, and cut what is open | yes | no | yes |
| Ask before something new | yes, it waits for you | no | yes, the first try is refused and the next one goes by your answer |
| Read what is inside encrypted connections | yes, with OpenSSL 3 | no | yes, with OpenSSL 3, for programs that follow Windows’ proxy setting |
| Record packets | yes, with `libpcap` | yes | with Npcap |
| Warnings, rules, history, export, marks, notifications | yes | yes | yes |
| Command line and server for AI agents | yes | yes | yes, as `ice-cli.exe` |

On a Mac only Apple’s own kind of network extension can block or read along, and it has to be written in Swift or Objective-C and signed by Apple’s rules. The Mac app has one. Here, rules only point things out, and Ice says so.

## What it can’t do

- **Without the service**, and on Macs and Windows also with it: a connection that opens and closes between two looks can be missed. Without it the names are missing too, unless Ice may listen: `sudo setcap cap_net_raw+ep build/ice` on Linux.
- **Names:** lookups that are encrypted themselves (DNS over HTTPS) stay unknown. The greeting of the connection says the name in most cases.
- **Rules for sites on Windows:** Windows filters know addresses and no names, so Ice makes a filter for each address that a lookup led to. The first connection right after a new lookup can get through for a moment before Ice cuts it. Two sites at one address can’t be told apart there: when you allow one of them for a program, it reaches the other as well for the next five minutes. Programs that look names up over HTTPS themselves aren’t held back by a rule for a site, only by one for an address or for the program.
- **Lockdown** also holds back lookups when the server that answers them is outside your own network. Allow its address with a rule.
- **Reading along on Windows** goes through a proxy in Ice’s window, and only while that runs. Browsers and most programs follow the setting, `curl` and some others don’t. If Ice crashes, a second small process puts the setting back.
- **Reading along on Linux** needs the site’s name before the connection opens, so Ice must have seen the lookup. Neither blocking nor reading covers what containers and virtual machines send through this computer.
- **Reading along:** only for the apps and sites you choose, and not for those that insist on a certificate of their own. HTTP/3 can’t be read. Ice can turn it away so that the app goes on over HTTP/2.
- **JA4 fingerprints** leave out the signature algorithms, like those of the Mac app. The last part doesn’t match public lists.
- **Notifications on a Mac** come from Script Editor, because Ice has no bundle of its own yet.
- **Screen readers:** the keyboard reaches everything, but there are no labels for assistive technology yet.
- **Installers:** there are none yet, and nothing is signed.

## Ask it from a terminal or an agent

`ice help` lists the commands. `ice summary --since 24h` says who talked to whom, `ice connections --app curl` lists single connections, and `--json` gives the same to a program. `ice serve` answers an AI agent through the Model Context Protocol. All of them can only read.

Under Settings, General, Ice can also share its numbers with Prometheus, on this computer only, on port 9464.

## What it keeps

The last 7 days, at most 25,000 connections or 2 GB, and totals for each hour up to 90 days, in files only you can read. The main one is a SQLite database, opened with the system’s own SQLite. On Linux that is the package `libsqlite3-0` or `sqlite`, and without it Ice works but remembers nothing. Settings can clear them, and `ice --forget` erases everything. Nothing about your traffic leaves the computer. Once a day Ice asks GitHub whether there is a newer version, and you can turn that off.

| | |
| :--- | :--- |
| macOS | `~/Library/Application Support/Ice Odin/` |
| Linux | `~/.local/share/Ice Odin/` |
| Windows | `%APPDATA%\Ice Odin\` |

## How it is built

One package, in `src/`. No framework: SDL opens the window and draws triangles, everything else is here.

| | |
| :--- | :--- |
| `main.odin` | The window, and when something is drawn. It sleeps until the pointer, the keyboard, the network or a moment it asked for wakes it |
| `ui.odin`, `field.odin`, `controls.odin` | What the pointer is on, what has the focus, what lies on top |
| `draw.odin`, `theme.odin`, `motion.odin` | Letters, shapes, every size and colour, springs and fades |
| `explorer.odin`, `views.odin`, `settings.odin`, `asking.odin`, `packets_view.odin` | Where the reader is, and what they see there |
| `store.odin`, `older.odin`, `board.odin`, `story.odin`, `words.odin` | What Ice remembers, as lines and in plain words |
| `examine.odin`, `lists.odin`, `secrets.odin`, `identify*.odin` | What is worth a look, and who made a program |
| `monitor.odin`, `names.odin`, `sight.odin` | Looking at the system without the service, and who of the two counts |
| `service*.odin`, `server.odin`, `cable*.odin`, `link.odin`, `delivery.odin` | The service, its socket, and how nothing is lost while the window is closed |
| `filter*.odin`, `firewall.odin`, `system_filter_*.odin` | Deciding about a connection, and what each system has to do for it. `filter_plan.odin` turns the rules into filters that Windows can have beforehand |
| `relay.odin`, `proxy.odin`, `tls.odin`, `authority*.odin` | Reading along, and the certificate made for it |
| `reading_here*.odin`, `system_proxy*.odin` | The same from the window on Windows, and its proxy setting |
| `dns.odin`, `tls_hello.odin`, `quic.odin`, `http*.odin`, `packet*.odin` | One file for each thing that is spoken |
| `record.odin`, `database*.odin`, `journal.odin` | What is on disk |
| `ask.odin`, `command_*.odin`, `agent.odin` | The command line, and the server for agents |
| `*_darwin.odin`, `*_linux.odin`, `*_windows.odin` | The only files that differ between systems |

The window and the service are one program. They speak over a local socket that only the reader who installed the service can open, and each checks who the other is. When the service ends, for whatever reason, everything goes through.

A frame is built from nothing each time it is needed. The next click is answered with the places of the frame that is on screen. The network's threads only hand over events, so only the main thread touches the store and nothing there needs a lock.

The owners of addresses come from `IceKit/Sources/IceKit/Resources/networks.bin`, the same table as in the Mac app. Sizes, colours and words are ported from `Ice/Design/Theme.swift` and `IceKit/Sources/IceKit/Story/`: a change there belongs here too.

## Tests

`./build.sh test` runs all of them in about half a minute. They feed noise to every parser, take the record apart, compare the filter with its rules, and click and type at the real pages without a window. `./build.sh test -sanitize:address` looks for reads past the end.

Two scripts for Linux try things between real programs, on networks and with certificates of their own, so the computer they run on notices nothing. They need `sudo` and take up to a minute:

- `tests/filter_linux.sh`: rules, asking, cutting, and a service that dies.
- `tests/reading_linux.sh`: `curl` and `openssl`, read along.

`tests/filter_windows.ps1` does both on Windows, with the real service. It changes the computer’s settings and trusts a certificate, so it is only for one that nobody needs. CI runs it on every push that touches this folder.

`tests/ask.py build/ice` asks Ice what it recorded, as a terminal and as an agent.

`ice --shot home.png --page home` draws a page without a window or a graphics card, the same on every run. `ice --help` lists the pages. Add `--theme light`, `--size 820x520`, or `--after 0.1` to stop in the middle of a motion.
