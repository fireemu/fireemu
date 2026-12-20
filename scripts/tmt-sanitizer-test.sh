#!/bin/sh
# tmtc sanitizer_test_cmd. Reruns surviving mutants across all suites under ASan+UBSan.
# tmtc runs up to -j invocations in parallel, and each scripts/run-suites.sh spawns ~60 process groups at once.
# On Ubuntu with -j 16, that exceeded the 24GB memory limit and got OOM-killed with zero ASan verdicts (2026-12-10).
# Load-induced timeouts and port collisions could also mark equivalent mutants as killed.
# Serialize full-suite ASan runs machine-wide to FEMU_SAN_SLOTS (default 3). Wait time counts toward tmtc's timeout
# (3x normal test), though timeouts are recorded as inconclusive rather than killed.
# Failed groups are rerun alone and only failures that repeat are kept (FEMU_SUITES_RECHECK, run-suites.sh).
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
