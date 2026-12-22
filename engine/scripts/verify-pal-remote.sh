#!/bin/sh
# Run scripts/verify-pal.sh on the Ubuntu host (ssh alias `ubuntu`, 32 cores). Syncs the working tree to ~/work/lanes/<name>/
# (keeping remote build/ to reuse proof stamps) and runs scripts/run-verify-ubuntu.sh as a capped transient service.
# Allowed only on dates recorded in /private/tmp/femu-ubuntu-ok until the recorded end hour (default 20:00).
#
# Usage: sh scripts/verify-pal-remote.sh <lane-name> [verify-pal.sh args...]
#   FEMU_VERIFY_JOBS (default 12; max 2 concurrent lanes on Ubuntu), FEMU_MEM_MAX (default 24G)
# Verified on 2026-12-18 across 867 kernels that verdicts match Mac (10 of 2618 generated files differed only in
# uint64_t typedef spelling; all proved on both hosts).
set -eu
cd "$(dirname "$0")/.."
host=${FEMU_REMOTE_HOST:-ubuntu}
name=${1:?lane name}
shift
case "$name" in *[!A-Za-z0-9._-]*) echo "verify-pal-remote: bad lane name" >&2; exit 2 ;; esac
# Record format is "<date> <end-hour>" (e.g., 2026-12-18 24). Omitting the hour defaults to 20.
ok_line=$(cat /private/tmp/femu-ubuntu-ok 2>/dev/null || true)
ok_date=${ok_line%% *}
end_hour=20
case "$ok_line" in *" "*) end_hour=${ok_line#* } ;; esac
case "$end_hour" in ''|*[!0-9]*) echo "verify-pal-remote: invalid end hour in approval file: $end_hour" >&2; exit 2 ;; esac
if [ "$end_hour" -gt 24 ]; then end_hour=24; fi
if [ "$ok_date" != "$(date -Idate)" ]; then
  echo "verify-pal-remote: today's Ubuntu approval is not recorded; run on Mac" >&2; exit 2
fi
hour=$(date +%H | sed "s/^0//")  # "08" is not octal; expr would exit 1 on 0 under set -e
minute=$(date +%M | sed "s/^0//")
if [ "$hour" -ge "$end_hour" ]; then
  echo "verify-pal-remote: past ${end_hour}:00; not using Ubuntu" >&2; exit 2
fi
# Seed new lanes with already-verified stamps on Ubuntu (stamps are content-addressed, so only changed kernels run).
ssh -o BatchMode=yes "$host" "mkdir -p work/lanes/$name/build/pal-proof && \
  find work/fireemu-fstar-pal/build/pal-proof -maxdepth 1 -name '*.ok' -exec cp --update=none {} work/lanes/$name/build/pal-proof/ \\;"
rsync -a --delete --exclude /build/ --exclude /docs.local/ --exclude /.git --exclude /.worktree/ --exclude target/ --exclude node_modules/ --exclude /tools/diff-oracle/ --exclude /tools/conformance-oracle-go/ --bwlimit=20000 ./ "$host:work/lanes/$name/"
# Cap concurrent runs on Ubuntu to 2 (12 jobs each fits 32 cores and 48GiB total memory cap).
# Slots are ~/work/lanes/.slot-<n> dirs recording owner (Mac hostname:PID); reclaimed if owner exited.
me="$(hostname -s):$$"
slot=""
waited=0
while [ -z "$slot" ]; do
  for n in 1 2; do
    lock="work/lanes/.slot-$n"
    if ssh -o BatchMode=yes "$host" "mkdir $lock 2>/dev/null && echo '$me' > $lock/owner"; then
      slot=$lock
      break
    fi
    holder=$(ssh -o BatchMode=yes "$host" "cat $lock/owner 2>/dev/null" || true)
    if [ "${holder%%:*}" = "$(hostname -s)" ] && ! kill -0 "${holder##*:}" 2>/dev/null; then
      ssh -o BatchMode=yes "$host" "rm -rf $lock"
    fi
  done
  if [ -z "$slot" ]; then
    if [ "$waited" -ge 3600 ]; then
      echo "verify-pal-remote: no Ubuntu slot freed within 1 hour; run on Mac" >&2; exit 3
    fi
    sleep 30
    waited=$((waited + 30))
  fi
done
trap 'ssh -o BatchMode=yes "$host" "rm -rf $slot"' EXIT INT TERM
hour=$(date +%H | sed "s/^0//")  # "08" is not octal; expr would exit 1 on 0 under set -e
minute=$(date +%M | sed "s/^0//")
if [ "$hour" -ge "$end_hour" ]; then
  echo "verify-pal-remote: past ${end_hour}:00 while waiting for slot" >&2; exit 2
fi
# Cap runtime to finish before end_hour.
minutes=$(( (end_hour - hour) * 60 - minute - 5 ))
ssh -o BatchMode=yes "$host" "cd work/lanes/$name && FEMU_UNIT=femu-pal-$name FEMU_TIMEOUT_MIN=$minutes \
  FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-12} FEMU_MEM_MAX=${FEMU_MEM_MAX:-24G} ./scripts/run-verify-ubuntu.sh scripts/verify-pal.sh $*"
