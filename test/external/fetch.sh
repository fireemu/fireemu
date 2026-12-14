#!/bin/sh
# Fetches the external test suites that are too large to vendor into build/external/<name>, pinned by commit.
# A git commit id names the whole tree, so a matching HEAD is the integrity check. Test data is only parsed; h2spec
# is compiled for Linux and run only inside the disposable VM (scripts/conformance-h2spec.sh).
# Usage: sh test/external/fetch.sh <name>   (names: hpack-test-case, h2spec)
set -eu
cd "$(dirname "$0")/../.."
name=${1:?usage: fetch.sh <name>}
case "$name" in
  hpack-test-case) url=https://github.com/http2jp/hpack-test-case; rev=8a1406e7d14bfcb6c046021f13cc15cfb162726d ;;
  h2spec) url=https://github.com/summerwind/h2spec; rev=70ac2294010887f48b18e2d64f5cccd48421fad1 ;; # v2.6.0
  *) echo "fetch.sh: unknown suite $name" >&2; exit 2 ;;
esac
dest=build/external/$name
if [ -d "$dest/.git" ] && [ "$(git -C "$dest" rev-parse HEAD)" = "$rev" ]; then exit 0; fi
if [ -e "$dest" ]; then echo "fetch.sh: $dest exists at another revision; move it away first" >&2; exit 1; fi
mkdir -p build/external
git -c core.hooksPath=/dev/null clone --quiet --no-checkout "$url" "$dest"
git -C "$dest" -c core.hooksPath=/dev/null checkout --quiet --detach "$rev"
test "$(git -C "$dest" rev-parse HEAD)" = "$rev"
