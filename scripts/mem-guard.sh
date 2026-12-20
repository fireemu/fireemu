#!/bin/sh
# Memory watchdog for macOS. Verifies PID and process name before sending SIGTERM (SIGKILL after 5s) to any heavy
# proof/check process (z3, fstar.exe, test binaries, cbmc, clang) exceeding the per-process limit, or the largest one
# when system-wide free memory drops below the floor. Needed because ulimit -v and systemd-run do not apply on macOS.
# On 2026-12-18 the Mac hung from OOM while parallel proof lanes and ASan checks overlapped (root cause unconfirmed).
#
# Usage: sh scripts/mem-guard.sh   (runs until stopped; logs to ~/.claude/logs/femu-mem-guard.log)
#   FEMU_GUARD_PROC_GB (default 16), FEMU_GUARD_MIN_LEVEL (minimum kern.memorystatus_level, default 25)
set -u
limit_kb=$(( ${FEMU_GUARD_PROC_GB:-16} * 1048576 ))
min_level=${FEMU_GUARD_MIN_LEVEL:-25}
log=$HOME/.claude/logs/femu-mem-guard.log
mkdir -p "$(dirname "$log")"
heavy='^(z3|z3-[0-9.]+|fstar\.exe|test_main|test_main_asan|test_main_iter|cbmc|goto-cc|clang|pal)$'
stop() {
  pid=$1 why=$2
  name=$(ps -o comm= -p "$pid" 2>/dev/null | sed 's#.*/##')
  printf '%s\n' "$name" | grep -Eq "$heavy" || return 0
  echo "$(date '+%F %T') stop $pid $name: $why" >>"$log"
  kill -TERM "$pid" 2>/dev/null
  sleep 5
  if kill -0 "$pid" 2>/dev/null && [ "$(ps -o comm= -p "$pid" 2>/dev/null | sed 's#.*/##')" = "$name" ]; then
    kill -KILL "$pid" 2>/dev/null
  fi
}
echo "$(date '+%F %T') start: per-process ${FEMU_GUARD_PROC_GB:-16}GB, memorystatus_level >= $min_level" >>"$log"
while :; do
  rows=$(ps -axo pid=,rss=,comm= | awk '{n=$3; sub(/.*\//,"",n); print $1, $2, n}' | grep -E " (z3|z3-[0-9.]+|fstar\.exe|test_main|test_main_asan|test_main_iter|cbmc|goto-cc|clang|pal)$" | sort -k2 -nr)
  echo "$rows" | while read -r pid rss name; do
    [ -n "$pid" ] && [ "$rss" -gt "$limit_kb" ] && stop "$pid" "rss ${rss}KB over the per-process limit"
  done
  level=$(sysctl -n kern.memorystatus_level 2>/dev/null || echo 100)
  if [ "$level" -lt "$min_level" ]; then
    top=$(echo "$rows" | head -1)
    [ -n "$top" ] && stop "${top%% *}" "memorystatus_level $level below $min_level (largest heavy process)"
  fi
  sleep 5
done
