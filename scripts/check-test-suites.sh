#!/bin/sh
# sortとcommを、言語設定によらず同じ順で比べる（日本語のLinuxでは順が変わる）。
export LC_ALL=C
# test/suites/*.suiteが、test/test_main.cの全スイートをちょうど1回ずつ含むことを確かめる。
# tmtcのファイル別テスト選択はこのファイル群だけを実行するので、漏れたスイートは変異の判定に使われなくなる。
# 使い方: sh scripts/check-test-suites.sh [テストバイナリ]（既定はbuild/test_main）
set -eu
cd "$(dirname "$0")/.."
bin=${1:-./build/test_main}
all=$(FEMU_TEST_LIST_SUITES=1 "$bin")
if [ -z "$all" ]; then
  echo "check-test-suites: the test binary listed no suites" >&2
  exit 1
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/femu-suites.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
printf '%s\n' "$all" | sort > "$tmp/binary"
sed 's/#.*//; s/[[:space:]]//g; /^$/d' test/suites/*.suite | sort > "$tmp/listed"
uniq -d "$tmp/binary" > "$tmp/binary-dups"
uniq -d "$tmp/listed" > "$tmp/listed-dups"
sort -u "$tmp/binary" > "$tmp/binary-set"
sort -u "$tmp/listed" > "$tmp/listed-set"
comm -23 "$tmp/binary-set" "$tmp/listed-set" > "$tmp/missing"
comm -13 "$tmp/binary-set" "$tmp/listed-set" > "$tmp/unknown"
status=0
for entry in "binary-dups:duplicate binary suites" "listed-dups:duplicate manifest suites" "missing:missing manifest suites" "unknown:unknown manifest suites"; do
  file=${entry%%:*}
  label=${entry#*:}
  if [ -s "$tmp/$file" ]; then
    printf 'check-test-suites: %s: ' "$label" >&2
    cat "$tmp/$file" >&2
    status=1
  fi
done
if [ "$status" = 0 ]; then
  echo "check-test-suites: $(wc -l < "$tmp/binary-set" | tr -d ' ') suites in $(/bin/ls test/suites/*.suite | wc -l | tr -d ' ') files"
fi
exit "$status"
