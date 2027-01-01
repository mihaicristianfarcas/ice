#!/bin/sh
# Builds Ice for this Mac or Linux computer: build/ice. With "test" it runs the tests instead.
# Needs Odin (dev-2026-11) and SDL 3.
set -eu
cd "$(dirname "$0")"

command -v odin >/dev/null || { echo "Odin isn’t installed: https://odin-lang.org/docs/install" >&2; exit 1; }
# Odin brings the source of the small libraries it draws letters with. On Linux they have to be built once.
stb="$(odin root)/vendor/stb"
if [ "$(uname)" = Linux ] && [ ! -e "$stb/lib/stb_truetype.a" ]; then (cd "$stb/src" && sh ./build_stb.sh); fi

mkdir -p build
if [ "${1:-}" = test ]; then
	shift
	exec odin test src -out:build/ice-tests -debug -vet-unused -vet-style "$@"
fi
odin build src -out:build/ice -o:speed "$@"
echo "Built $(pwd)/build/ice"
