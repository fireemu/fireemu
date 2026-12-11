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
all=$(printf '%s\n' "$all" | sort)
listed=$(grep -hv '^[[:space:]]*#' test/suites/*.suite | sed 's/#.*//; s/[[:space:]]//g' | grep -v '^$' | sort)
dups=$(printf '%s\n' "$listed" | uniq -d)
missing=$(printf '%s\n' "$all" | comm -23 - "$(printf '%s\n' "$listed" | sort -u > "${TMPDIR:-/tmp}/femu-suites.$$"; echo "${TMPDIR:-/tmp}/femu-suites.$$")")
rm -f "${TMPDIR:-/tmp}/femu-suites.$$"
status=0
if [ -n "$dups" ]; then echo "check-test-suites: 複数のファイルにあるスイート: $dups" >&2; status=1; fi
if [ -n "$missing" ]; then echo "check-test-suites: どのファイルにも無いスイート: $missing" >&2; status=1; fi
[ "$status" = 0 ] && echo "check-test-suites: $(printf '%s\n' "$all" | wc -l | tr -d ' ')スイートが$(/bin/ls test/suites/*.suite | wc -l | tr -d ' ')ファイルに1回ずつある"
exit "$status"
