# What others made

Ice has no dependencies beyond what comes with macOS and Xcode. It does use two lists:

| List | Files | From | Terms |
| :--- | :--- | :--- | :--- |
| Who runs which range of addresses | `IceKit/Data/ip2asn-v4.tsv.gz`, `IceKit/Data/ip2asn-v6.tsv.gz`, and `networks.bin`, which is made from them | [iptoasn.com](https://iptoasn.com) | Public domain ([PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/)) |
| Which company made a network card | `IceKit/Sources/IceKit/Resources/manuf.gz` | [Wireshark](https://www.wireshark.org), written with `tshark -G manuf` | GPL, version 2 or later |

The longer block lists in Settings aren’t part of Ice. It downloads one only when you ask, from the people who keep it, under their terms.

Ice in Odin, in `odin/`, uses the same lists, and:

| What | Files | From | Terms |
| :--- | :--- | :--- | :--- |
| Its letters, Inter | `odin/fonts/` | [rsms/inter](https://github.com/rsms/inter) | [SIL Open Font License 1.1](odin/fonts/Inter-LICENSE.txt) |
| The window and the drawing, SDL 3 | none here. It comes with Odin on Windows, and from the system’s packages elsewhere | [libsdl.org](https://libsdl.org) | zlib |
