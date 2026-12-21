#!/bin/bash
# Run scripts/verify-pal.sh on Ubuntu (x86_64) as a memory-capped transient systemd unit using the same toolchain versions
# as Mac (official Linux F* 2026.11.15, bundled Z3, PAL 067e98f built with LLVM 22.1.8), waiting until completion.
#
# Usage: ./run-verify-ubuntu.sh [verify-script] [args...]
#   e.g.: ./run-verify-ubuntu.sh                              # full run (cached)
#         ./run-verify-ubuntu.sh scripts/verify-pal.sh --no-cache
# Env: FEMU_VERIFY_JOBS (default 12), FEMU_MEM_MAX (default 48G), FEMU_UNIT (default femu-verify-pal), FEMU_TIMEOUT_MIN (default 240)
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
T=$HOME/.local/share/toolchains
script=${1:-scripts/verify-pal.sh}
shift || true
jobs=${FEMU_VERIFY_JOBS:-12}
mem=${FEMU_MEM_MAX:-48G}
unit=${FEMU_UNIT:-femu-verify-pal}
timeout_min=${FEMU_TIMEOUT_MIN:-240}
log=$repo/build/$unit.log
mkdir -p "$repo/build"
: > "$log"

if systemctl --user is-active --quiet "$unit"; then
  echo "$unit is already running" >&2
  exit 1
fi
systemctl --user reset-failed "$unit" 2>/dev/null || true

start=$(date +%s)
systemd-run --user --unit="$unit" -q \
  -p MemoryMax="$mem" -p MemorySwapMax=0 -p RemainAfterExit=yes \
  -p StandardOutput="file:$log" -p StandardError="file:$log" \
  --working-directory="$repo" \
  --setenv=HOME="$HOME" \
  --setenv=PATH="$T/fstar/2026.11.15/bin:$T/llvm/22.1.8/bin:/usr/local/bin:/usr/bin:/bin" \
  --setenv=FSTAR_EXE="$T/fstar/2026.11.15/bin/fstar.exe" \
  --setenv=PAL_EXE="$T/pal/target/release/pal" \
  --setenv=PAL_ROOT="$T/pal" \
  --setenv=FEMU_VERIFY_JOBS="$jobs" \
  /bin/sh "$script" "$@"

peak=0
# RemainAfterExit=yes keeps Result and MemoryPeak readable after exit; poll only while SubState is running.
while [ "$(systemctl --user show -p SubState --value "$unit")" = running ]; do
  cur=$(systemctl --user show -p MemoryCurrent --value "$unit" 2>/dev/null || echo 0)
  case "$cur" in ''|*[!0-9]*) cur=0 ;; esac
  [ "$cur" -gt "$peak" ] && peak=$cur
  if [ $(( $(date +%s) - start )) -gt $((timeout_min * 60)) ]; then
    echo "timeout after ${timeout_min} min; stopping $unit" >&2
    systemctl --user stop "$unit"
    break
  fi
  sleep 5
done
result=$(systemctl --user show -p Result --value "$unit" 2>/dev/null || echo unknown)
rc=$(systemctl --user show -p ExecMainStatus --value "$unit" 2>/dev/null || echo unknown)
systemd_peak=$(systemctl --user show -p MemoryPeak --value "$unit" 2>/dev/null || echo "")
systemctl --user stop "$unit" 2>/dev/null || true
systemctl --user reset-failed "$unit" 2>/dev/null || true
end=$(date +%s)
tail -n 3 "$log"
echo "unit=$unit result=$result exit=$rc wall=$((end - start))s jobs=$jobs mem_max=$mem peak_sampled=$((peak / 1048576))MiB peak_systemd=${systemd_peak:-n/a} log=$log"
[ "$result" = success ]
