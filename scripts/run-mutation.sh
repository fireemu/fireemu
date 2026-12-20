#!/bin/sh
# Prepare for fast C mutation testing (tmtc), then forward all arguments to `tmtc analyze`.
# 1. Verify test/suites/*.suite contains every suite once (tmtc runs only reaching suites).
# 2. Prebuild objects with the same compiler that tmtc uses for source replay. The replay copies reuse unchanged objects.
# For direct source replay with sanitizer checks, also prebuild build/test_main_asan before tmtc copies the tree.
# For custom --build-cmd targets, prepare the exact targets at the current revision with the same CFLAGS.
# For example: make -j2 CC="$TMT_REAL_CC" build/test_main_iter build/femu_cli
# On the 95-mutant RTDB sample with tmtc 0.5.0 this reduced total time from 599 to 216 seconds including preparation.
# With tmtc 0.8.0, --source-only also builds objects under build/obj/tmt-source-cc. Keep them for repeat runs
# with the same flags and pass --parse-arg for any required parser flags the incremental build skips.
# 3. If tmtc supports --sanitizer-build-cmd, rerun surviving mutants under ASan+UBSan.
#    Mutants that only read one past an array end are invisible in normal builds and caught only by ASan.
#    Across femu_config.c (2026-12-09, 522 mutants), normal verdicts matched 100%, and 6 out-of-bounds loop-limit
#    mutants flipped to killed (~1.2x wall time). Set FEMU_MUT_NO_SANITIZER=1 to disable ASan reruns.
# Usage: sh scripts/run-mutation.sh [tmtc analyze args...]
#        Set TMTC_EXE=/path/to/tmtc to select another tmtc binary.
#         Do not wrap this in with-port-lock.sh: that would hold the lock for the whole campaign, builds included.
#         In the daytime, scripts/run-mutation-remote.sh moves a campaign off this machine.
#         Set TMT_REAL_CC to select a compiler for prebuild, instrumentation, and source replay.
set -eu
cd "$(dirname "$0")/.."
# For --help / -h, print this header and `tmtc analyze --help` without starting a run.
case "${1:-}" in
  -h|--help)
    sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
    echo
    "${TMTC_EXE:-tmtc}" analyze --help 2>/dev/null || true
    exit 0 ;;
esac
# Cap machine-wide concurrent mutation runs (default 2; override with FEMU_MUT_SLOTS, 0 disables).
# Overlapping worktree runs overload the CPU so baseline tests time out with zero verdicts (2026-12-09: 3 runs hit load 76
# on 18 cores). Slots are PID-stamped directories reclaimed when their owner dies.
slots=${FEMU_MUT_SLOTS:-2}
slot_root=${FEMU_MUT_SLOT_DIR:-/private/tmp/femu-mutation-slots}
slot_dir=""
release_slot() { [ -n "$slot_dir" ] && rm -rf "$slot_dir"; slot_dir=""; }
ticket=""
# FIFO queue: earlier arrivals take slots first using timestamp-PID tickets. Without tickets, a run was starved 2h25m (2026-12-10).
my_turn() {
  for t in $(/bin/ls "$slot_root/queue" 2>/dev/null | sort); do
    owner=${t##*-}
    if [ "$slot_root/queue/$t" = "$ticket" ]; then return 0; fi
    if kill -0 "$owner" 2>/dev/null; then return 1; fi
    rm -f "$slot_root/queue/$t"
  done
  return 0
}
if [ "$slots" -gt 0 ]; then
  mkdir -p "$slot_root/queue"
  ticket="$slot_root/queue/$(date +%s)$(printf '%05d' $(($$ % 100000)))-$$"
  : >"$ticket"
  trap 'rm -f "$ticket"; release_slot' EXIT
  trap 'rm -f "$ticket"; release_slot; exit 130' INT
  trap 'rm -f "$ticket"; release_slot; exit 143' TERM
  waited=0
  while [ -z "$slot_dir" ]; do
    n=0
    if ! my_turn; then n=$slots; fi
    while [ "$n" -lt "$slots" ]; do
      cand="$slot_root/slot-$n"
      if mkdir "$cand" 2>/dev/null; then
        echo $$ >"$cand/pid"
        slot_dir=$cand
        break
      fi
      owner=$(cat "$cand/pid" 2>/dev/null || echo "")
      if [ -n "$owner" ] && ! kill -0 "$owner" 2>/dev/null; then
        rm -rf "$cand"
        continue
      fi
      n=$((n + 1))
    done
    if [ -z "$slot_dir" ]; then
      [ "$waited" = 0 ] && echo "run-mutation: ${slots} other mutation runs active; waiting for a slot" >&2
      waited=1
      sleep 15
    fi
  done
  rm -f "$ticket"
fi

# Even with a slot, defer start while other workloads overload the machine (2026-12-10: load 109 with 2 slots).
# Wait until 1-min load average < FEMU_MUT_MAX_LOAD (default 3x CPUs, 0 disables), up to FEMU_MUT_LOAD_WAIT s (default 1800).
ncpu=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 8)
max_load=${FEMU_MUT_MAX_LOAD:-$((ncpu * 3))}
load_wait=${FEMU_MUT_LOAD_WAIT:-1800}
load_now() { LC_ALL=C uptime | sed 's/.*load average[s]*: *//' | awk '{gsub(",", "", $1); printf "%d", $1}'; }
if [ "$max_load" -gt 0 ]; then
  waited_s=0
  while [ "$(load_now)" -ge "$max_load" ] && [ "$waited_s" -lt "$load_wait" ]; do
    [ "$waited_s" = 0 ] && echo "run-mutation: load average $(load_now) >= ${max_load}; waiting to drop (max ${load_wait}s)" >&2
    sleep 30
    waited_s=$((waited_s + 30))
  done
  [ "$waited_s" -ge "$load_wait" ] && echo "run-mutation: load still high after ${load_wait}s; starting anyway (load $(load_now))" >&2
fi

tmtc=${TMTC_EXE:-tmtc}
# Match the prebuild compiler to tmtc, including toolchains installed outside /usr/bin.
if [ -z "${TMT_REAL_CC:-}" ]; then
  if [ -x /usr/bin/clang ]; then
    TMT_REAL_CC=/usr/bin/clang
  else
    TMT_REAL_CC=$(command -v clang) || {
      echo "run-mutation: clang not found; set TMT_REAL_CC to the compiler path" >&2
      exit 1
    }
  fi
fi
export TMT_REAL_CC
# If FEMU_MUT_MEMORY_MAX (e.g. 24G) is set on Linux, run builds and tmtc in a systemd scope with that cap and no swap.
# Waiting for a slot stays outside the scope so queued runs do not consume budget (scripts/run-mutation-remote.sh).
capped=""
if [ -n "${FEMU_MUT_MEMORY_MAX:-}" ] && command -v systemd-run >/dev/null 2>&1; then
  capped="systemd-run --user --scope -q -p MemoryMax=$FEMU_MUT_MEMORY_MAX -p MemorySwapMax=0"
fi
$capped make -j"${TMT_BUILD_JOBS:-8}" CC="$TMT_REAL_CC" build/test_main build/femu_cli >/dev/null
# The summary goes to stderr: tmtc writes its JSON or Markdown report on stdout.
sh scripts/check-test-suites.sh >&2
if [ "${FEMU_MUT_NO_SANITIZER:-0}" != 1 ] && "$tmtc" analyze --help 2>&1 | grep -q -- '--sanitizer-build-cmd'; then
  # Prebuild ASan objects in the source tree so only mutated files are recompiled.
  $capped make -j"${TMT_BUILD_JOBS:-8}" build/test_main_asan >/dev/null
  $capped "$tmtc" analyze \
    --sanitizer-build-cmd "make -j${TMT_BUILD_JOBS:-8} build/test_main_asan build/femu_cli" \
    --sanitizer-test-cmd "sh scripts/tmt-sanitizer-test.sh" \
    "$@"
else
  $capped "$tmtc" analyze "$@"
fi
