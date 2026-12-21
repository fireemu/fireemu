#!/bin/sh
# Fetches the external test suites that are too large to vendor into build/external/<name>: git repositories
# pinned by commit (a commit id names the whole tree, so a matching HEAD is the integrity check), and archives
# pinned by SHA-256. Test data is only parsed; h2spec
# is compiled for Linux and run only inside the disposable VM (scripts/conformance-h2spec.sh).
# Usage: sh test/external/fetch.sh <name>   (names: hpack-test-case, h2spec, JSONTestSuite, wycheproof, nist-shs, nist-hmac,
# nist-aes, wpt-url)
set -eu
cd "$(dirname "$0")/../.."
name=${1:?usage: fetch.sh <name>}
case "$name" in
  hpack-test-case) url=https://github.com/http2jp/hpack-test-case; rev=8a1406e7d14bfcb6c046021f13cc15cfb162726d ;;
  h2spec) url=https://github.com/summerwind/h2spec; rev=70ac2294010887f48b18e2d64f5cccd48421fad1 ;; # v2.6.0
  JSONTestSuite) url=https://github.com/nst/JSONTestSuite; rev=1ef36fa01286573e846ac449e8683f8833c5b26a ;;
  wycheproof) url=https://github.com/C2SP/wycheproof; rev=c0cfeee0654850a5f407628a00381e6e685227cd ;;
  nist-shs | nist-hmac | nist-aes)
    cavp=https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents
    case "$name" in
      nist-shs) zip=shs/shabytetestvectors.zip; sha=929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8 ;;
      nist-hmac) zip=mac/hmactestvectors.zip; sha=418c3837d38f249d6668146bd0090db24dd3c02d2e6797e3de33860a387ae4bd ;;
      nist-aes) zip=aes/KAT_AES.zip; sha=a203b16c9246b2ebae31dee5de21a606be80cf78ceabaca37150236fa098eb60 ;;
    esac
    dest=build/external/$name
    if [ -f "$dest/.sha256" ] && [ "$(cat "$dest/.sha256")" = "$sha" ]; then exit 0; fi
    if [ -e "$dest" ]; then echo "fetch.sh: $dest exists from another archive; move it away first" >&2; exit 1; fi
    mkdir -p "$dest"
    curl -sSfL "$cavp/$zip" -o "$dest.zip"
    echo "$sha  $dest.zip" | shasum -a 256 -c - >/dev/null
    unzip -q -j "$dest.zip" -d "$dest"
    rm -f "$dest.zip"
    echo "$sha" > "$dest/.sha256"
    exit 0
    ;;
  wpt-url)
    # web-platform-tests url/resources/urltestdata.json (BSD-3-Clause), one file pinned by commit and SHA-256.
    rev=c48bc075b749f4c0e5801fb8768f645452b672bf
    sha=3a3b289969b327a7801c62cc05001a441bb4b8acd64ef33c4b8b761f04640af3
    dest=build/external/wpt-url
    if [ -f "$dest/.sha256" ] && [ "$(cat "$dest/.sha256")" = "$sha" ]; then exit 0; fi
    if [ -e "$dest" ]; then echo "fetch.sh: $dest exists from another revision; move it away first" >&2; exit 1; fi
    mkdir -p "$dest"
    curl -sSfL "https://raw.githubusercontent.com/web-platform-tests/wpt/$rev/url/resources/urltestdata.json" \
      -o "$dest/urltestdata.json"
    echo "$sha  $dest/urltestdata.json" | shasum -a 256 -c - >/dev/null
    echo "$sha" > "$dest/.sha256"
    exit 0
    ;;
  *) echo "fetch.sh: unknown suite $name" >&2; exit 2 ;;
esac
dest=build/external/$name
if [ -d "$dest/.git" ] && [ "$(git -C "$dest" rev-parse HEAD)" = "$rev" ]; then exit 0; fi
if [ -e "$dest" ]; then echo "fetch.sh: $dest exists at another revision; move it away first" >&2; exit 1; fi
mkdir -p build/external
git -c core.hooksPath=/dev/null init --quiet "$dest"
git -C "$dest" -c core.hooksPath=/dev/null fetch --quiet --depth 1 "$url" "$rev"
git -C "$dest" -c core.hooksPath=/dev/null checkout --quiet --detach FETCH_HEAD
test "$(git -C "$dest" rev-parse HEAD)" = "$rev"
