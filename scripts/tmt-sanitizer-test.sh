#!/bin/sh
# tmtcのsanitizer_test_cmd。生き残った変異をASan+UBSanのビルドで全スイート流し直す。
# tmtcはこれを最大-j本同時に流し、1本ごとにscripts/run-suites.shが約60グループのプロセスを同時に立てる。
# Ubuntu機の-j 16では、24GBのメモリ上限を超えてカーネルに止められ、ASanの再判定が1件も残らなかった
# （2026-12-10）。負荷によるタイムアウトやポートの衝突で、等価な変異が検出扱いになることもあった。
# そこで、全スイートのASan実行をマシン全体でFEMU_SAN_SLOTS本（既定3）に絞る。枠を待つ時間もtmtcの
# タイムアウト（通常のテストの3倍）に含まれるが、タイムアウトは検出扱いにならない（判定不能）。
# 失敗したグループは単独で流し直し、そこでも失敗したものだけを失敗とする（FEMU_SUITES_RECHECK、run-suites.sh）。
set -eu
cd "$(dirname "$0")/.."
slots=${FEMU_SAN_SLOTS:-3}
root=${FEMU_SAN_SLOT_DIR:-/tmp/femu-sanitizer-slots}
mkdir -p "$root"
slot=""
trap '[ -n "$slot" ] && rm -rf "$slot"' EXIT
trap '[ -n "$slot" ] && rm -rf "$slot"; exit 143' TERM
trap '[ -n "$slot" ] && rm -rf "$slot"; exit 130' INT
while [ -z "$slot" ]; do
  n=0
  while [ "$n" -lt "$slots" ]; do
    cand="$root/slot-$n"
    if mkdir "$cand" 2>/dev/null; then
      echo $$ >"$cand/pid"
      slot=$cand
      break
    fi
    owner=$(cat "$cand/pid" 2>/dev/null || echo "")
    if [ -n "$owner" ] && ! kill -0 "$owner" 2>/dev/null; then
      rm -rf "$cand"
      continue
    fi
    n=$((n + 1))
  done
  [ -z "$slot" ] && sleep 1
done
FEMU_SUITES_RECHECK=1 ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
  sh scripts/run-suites.sh ./build/test_main_asan
