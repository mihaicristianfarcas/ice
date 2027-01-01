<div align="center">

<img src="docs/media/icon.png" width="112" alt="">

# Ice

**Shows every connection your Mac makes, from start to finish.**

<a href="https://download.ice.mihaicristian.dev/Ice.dmg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/download-dark.svg">
  <img src="docs/media/download-light.svg" width="176" alt="Download Ice">
</picture>
</a>
<br><br>

Free, for Apple silicon Macs with macOS 27

[Website](https://ice.mihaicristian.dev) &nbsp;&nbsp; [Guide](docs/GUIDE.md) &nbsp;&nbsp; [Everything it does](docs/FEATURES.md) &nbsp;&nbsp; [Build it](docs/BUILDING.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/film-dark.webp">
  <img src="docs/media/film-light.webp" width="860" alt="The list of apps that are online, each with a line of what it sent and received. Music is opened, and its line becomes a connection with its stops: started, looked up, connected, secured, talked.">
</picture>

</div>

The lights on my ethernet adapter kept blinking while none of my apps were open, and I wanted to know why. So I made Ice.

Every app is there with the sites it goes to, a line for each. What it sent is above the line, what it received is below. Click one to read what happened: which program it was, what started it, where it went, who runs that place, and how much was said.

I didn’t want raw data or a crowded dashboard. Ice is simple, minimal and very fast.

## It says what looks odd, and why

A program that nobody signed. One that calls on a fixed schedule, or sends far more than it gets. If it’s fine, say so, and it won’t come up again.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/odd-dark.webp">
  <img src="docs/media/odd-light.webp" width="760" alt="A program called updater, with two warnings: it isn’t signed by anyone, and it runs from an odd place.">
</picture>

</div>

## It can read what’s inside

Only for the apps and sites you choose, once you trust its certificate. The part that does this is off until then.

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/inside-dark.webp">
  <img src="docs/media/inside-light.webp" width="760" alt="A request that a program made, with the answer it got, laid out as JSON.">
</picture>

</div>

## And it can

- **Block.** An app or a site, for 15 minutes, for an hour, or until you allow it. Drag across a line to cut it. Or let Ice ask you about each new connection.
- **Record packets.** Of one connection or a whole network, with filters, whole conversations and `.pcap` files.
- **Look back.** The last 25,000 connections, and totals for 90 days.
- **Answer in Terminal.** `ice-cli summary --since 1h` says who talked to whom, as text or JSON.
- **Answer your AI agent.** Over MCP. It can look, but not block or allow anything.

## It stays out of the way

- **Your network goes on.** Until you make a rule, Ice only watches. No connection is blocked or held back, and when you quit Ice, your network goes on.
- **It’s light.** With its window closed, it takes less than 1% of one core and 30 to 60 MB of memory. [How that was measured](docs/PERFORMANCE_AND_RELIABILITY.md)
- **What it sees stays on your Mac.** Ice goes online for itself only to look for a new version once a day, which you can turn off, and to download a block list or an update when you ask.

It can’t do everything. [What it can’t do](https://ice.mihaicristian.dev/details#limits) is written down too.

## Install it

1. [Download Ice](https://download.ice.mihaicristian.dev/Ice.dmg), open the disk image, and drag Ice to **Applications**. It’s signed, and Apple has notarized it.
2. Open it and choose **Turn on**. macOS asks you twice, and the page in Ice says where to click.

> [!IMPORTANT]
> To remove it, use **Settings**, **General**, **Remove…**. Don’t just drag Ice to the Trash: macOS can keep its extension on, and that goes on blocking. [What to do if that has happened](docs/GUIDE.md#remove-it)

## How it works

```mermaid
flowchart LR
    apps["Your apps"] --> macos["macOS"] --> net["The internet"]
    macos -. "says what opens" .-> ext["Ice’s extension<br/>sees and blocks"]
    ext -- "checked on both ends" --> app["Ice<br/>shows and remembers"]
    app -. "read only" .-> cli["ice-cli and<br/>your AI agent"]
```

macOS runs the extension in the background, also before anybody logs in. The app shows what it saw. Everything that decides something is in `IceKit`, a library that is tested without either of them.

- [Architecture](docs/ARCHITECTURE.md): how the parts work together
- [Performance and reliability](docs/PERFORMANCE_AND_RELIABILITY.md): what was measured, and how
- [AGENTS.md](AGENTS.md): the rules for changing Ice, for people and for AI agents

## Build it

The tests and **Ice Dev**, a copy of the app with made-up traffic, need no developer account:

```bash
git clone https://github.com/mihaicristianfarcas/ice.git && cd ice
(cd IceKit && swift test)

brew install xcodegen && xcodegen generate
xcodebuild -project Ice.xcodeproj -scheme "Ice Dev" -configuration Debug -derivedDataPath build build
open "build/Build/Products/Debug/Ice Dev.app"
```

All of Ice, with its extension, needs a paid one. [Building Ice](docs/BUILDING.md) says what to change for it.

## Help

Found something broken? [Open an issue](https://github.com/mihaicristianfarcas/ice/issues/new/choose). Want to change something? [Start here](CONTRIBUTING.md). Found a way around a rule, or into what Ice keeps? Please [report it privately](SECURITY.md).

## Licence

[GPL-3.0](LICENSE). Ice uses two lists that others made: [who and under which terms](THIRD_PARTY.md).
