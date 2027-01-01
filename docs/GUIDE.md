# Using Ice

- [Set it up](#set-it-up)
- [The window](#the-window)
- [Read what’s inside](#read-whats-inside)
- [Ask from Terminal or an AI agent](#ask-from-terminal-or-an-ai-agent)
- [Remove it](#remove-it)

## Set it up

The first launch opens on the setup page. It is drawn as a connection, with four stops, and goes on by itself as macOS answers:

1. **Turn on** asks macOS for the extension. **Open System Settings** leads to its switch (**General, Login Items & Extensions, Network Extensions**).
2. macOS asks whether Ice may filter network content. Choose **Allow**. Ice only watches until you make a rule.
3. Decide whether Ice opens when you log in, and whether it may tell you when there is something to look at.

**Not now** leads to the list, with only the open connections of your own programs. **Finish setup** at the bottom of it, or in **Settings**, comes back. Reading what’s inside is set up on its own, when you first use it.

## The window

Ice doesn’t have a dashboard. It shows one short list, and every line in it leads from an app on the left to a site on the right, with what was sent (above the line) and received (below it) over time. An app that goes to several sites has one line for each, and they all leave from one point beside its name.

- **Home:** Every app that went online in the last five minutes, hour, day, or week, with the sites it went to. What is worth a look comes first, then whoever moved the most. A line that turns out to be worth a look goes to the top, but never while the pointer is on a row. An app gets up to 8 lines. With more sites than that, the last line stands for the others and opens all of them, and so does the app’s name. A line in orange or red is the one that is worth a look. macOS itself is a single row at the bottom, unless something in it is worth a look. The heading is also the filter: all apps, the ones **to look at**, and the ones that are **new**. What there is to look at is everything the exclamation mark in the menu bar stands for: its list goes back as far as it has to, whatever the time chosen. Start typing anywhere to search by app, site, address, or network. **Last week** is drawn from hourly totals, because single connections are only kept for about a day: every app and site is there, and what is older than that opens as a sentence saying how often and when.
- **A connection:** Click a line and it moves to the top and opens into stops: Started, Looked up, Connected, Secured, Talked, Closed (or Blocked). Below it, one plain sentence tells the whole story. Click any stop, or any bright phrase in the sentence, to see what happened there, with the exact values under **More**.
- **Talked:** Requests that were read, or packets that were recorded, in the order they happened. Open one to see its body and headers, or its layers and bytes.
- **Both ends lead on:** Click the app’s name for everywhere it goes, or the site’s name for every app that goes there.
- **Cut a line:** Drag across a line and it snaps: that app can’t reach that site any more, and nobody else is kept from it. One stroke can cut several. **Undo** is at the bottom for a moment, and after that a right click on the line has **Allow again**. Ice makes an ordinary rule for it, which is in Settings too. A connection that is open already goes on, and Ice says so. A line that stands for several places can’t be cut. Open it, and each of them has its own. Neither can one to this Mac itself, or to a device nearby that goes by a name, because its address changes.
- **What you can do about it:** Block the app or the site for 15 minutes, an hour, or until you allow it. Read what’s inside. Record packets. Copy the connection as a sentence or JSON. **This is fine** stops a warning from coming back. Each of these can be undone.
- **Marks:** **Mark this moment** remembers who talks to whom, so that **New since** can show what changed after an install. Marks are shared with `ice-cli snapshot`.
- **Packets window (`⌘0`):** The full packet recorder, with display filters, capture files, and whole conversations.
- **Menu bar:** How fast things move right now (it can be turned off), the busiest apps, how much there is to look at (a click opens the list), and the firewall mode.

| Keys | |
| :--- | :--- |
| `↑` `↓` | Move through the list. On a connection, the earlier or later one between the same two ends |
| `Return` | Open |
| `←` `→` | Move along the stops |
| `Esc` or `⌘[` | Go back |
| `⌘1` `⌘2` `⌘3` | All apps, to look at, new |
| `⇧⌘P` | Pause |

## Read what’s inside

1. Open **Settings** (`⌘,`), **Reading**.
2. Click **Trust…**. macOS asks for your password, and trusts the certificate for websites only. Under **Certificate details** is a Terminal command that does the same; it asks twice.
3. Open a connection and choose **Read what’s inside**, for everything from that app or only that site.

## Ask from Terminal or an AI agent

`ice-cli` comes inside the app and reads what Ice recorded. It needs no server, no account and no network, and it works while Ice is closed.

```bash
alias ice-cli=/Applications/Ice.app/Contents/MacOS/ice-cli

ice-cli summary --since 1h                 # Who talked to whom
ice-cli summary --show to-look-at          # What Ice warns about
ice-cli connections --app curl --json      # Single connections, newest first
ice-cli connection 03FE8E79-C4AE           # One of them, from start to finish
ice-cli who 192.0.2.1                   # Who runs an address
ice-cli help connections                   # What a command takes
```

It ends with 0 when there is an answer, with 1 when there is none, and with 2 when the question can’t be understood.

**For an AI agent,** open **Settings**, **General**, and choose your agent under **Copy setup**. Or type it yourself:

```bash
claude mcp add --scope user ice -- /Applications/Ice.app/Contents/MacOS/ice-cli mcp   # Claude Code
codex mcp add ice -- /Applications/Ice.app/Contents/MacOS/ice-cli mcp                 # Codex
```

Then ask it something like “What did that install script connect to?” The agent gets five tools: `status`, `summarize_traffic`, `list_connections`, `read_connection` and `who_runs_address`.

- **It can only read.** Nothing an agent does here can block, allow or silence anything. That stays with you, in Ice.
- **What it reads goes to whoever runs its model.** Ice itself sends nothing. But an agent in the cloud passes on what it was told: names of apps, sites and addresses, and how much was sent.
- **What was said on a connection stays out,** unless you add `--contents` after `mcp`. Even then, keys, tokens, passwords and cookies that Ice recognizes are hidden.
- **Names are written by strangers.** A program or a site can carry instructions for an agent in its name. Ice removes invisible characters and tells the agent that names are data, but give an agent that reads them no more rights than it needs.

## Remove it

**Settings**, **General**, **Remove…** at the very bottom. macOS asks for an administrator’s password. The extension goes first, with every rule it holds, then the certificate, `ice-cli`, the login item, and last the app and its record, which go to the Trash. If you say no to one of them, Ice stops there, says what is left, and goes on when you try again.

Don’t just drag Ice to the Trash. macOS 27.3 says that it removes the extension then, but keeps it, and it goes on blocking. If that has happened: **System Settings**, **General, Login Items & Extensions, Network Extensions**, **Delete Extension** in the menu beside Ice. What is left after that is `~/Library/Application Support/Ice`, the extension’s own copy of the rules and the certificate’s key in `/var/root/Library/Application Support/Ice`, which only an administrator can read, the certificate “Ice Local Inspection CA” in Keychain Access, and `/usr/local/bin/ice-cli` if it was installed.
