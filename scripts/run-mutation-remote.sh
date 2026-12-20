#!/bin/sh
# Run mutation testing (scripts/run-mutation.sh) on the Ubuntu host (ssh alias `ubuntu`, 32 cores). Same arguments as run-mutation.sh.
# Avoids queueing on the Mac's shared slots (2) and Mac overload (2026-12-10: load 60-70, >1h/run, 3 queued).
#
# Usage: sh scripts/run-mutation-remote.sh --format json --out <mac-output.json> [tmtc analyze args...]
#   - Syncs the current worktree (tracked files, uncommitted edits, untracked files; excluding build/ and docs.local/)
#     to ~/work/femu-offload/trees/<worktree-name> on Ubuntu and runs run-mutation.sh there.
#   - Copies the result back to the Mac path passed via --out (stored remotely as trees/<name>/mut-out.json).
#   - Allowed daytime only (user policy): FEMU_REMOTE_FROM (default 9) to FEMU_REMOTE_UNTIL (default 20).
#     Stops at the end time (timeout bounds remaining time). Before start time or with less than
#     FEMU_REMOTE_MIN_MINUTES (default 30) left, exits 75 without starting (caller falls back to Mac).
#   - On Ubuntu, builds and tmtc run inside a systemd-run scope with a memory cap (FEMU_REMOTE_MEM, default 32G;
#     3 concurrent ASan suites need ~18GB plus ~7GB in /tmp, so 24G OOM-killed) and no swap (FEMU_MUT_MEMORY_MAX).
#     Waiting for a slot stays outside the scope. Remote slots: FEMU_REMOTE_SLOTS (default 2), each at -j 16.
#     Waits while load average exceeds 48 since Ubuntu is shared with other work (vitest, Firebase emulator, browser).
#   - Exits 75 if Ubuntu is unreachable (caller falls back to Mac).
#   - Mutants on shared paths run all suites before surviving (~150s each). Passing only relevant suites via
#     --test-files 'test/suites/4*.suite' speeds this up (kills remain valid; only survivors are over-counted).
#     FEMU_MUT_NO_SANITIZER=1 passes through to Ubuntu (to defer ASan reruns to remaining rows).
# Linux verdicts were verified to match Mac (2026-12-10, 105 mutants across femu_auth_view.c and femu_storage_quota.c;
# ASan reruns matched once scripts/tmt-sanitizer-test.sh capped concurrency).
set -eu
cd "$(dirname "$0")/.."
host=${FEMU_REMOTE_HOST:-ubuntu}
from=${FEMU_REMOTE_FROM:-9}
until_h=${FEMU_REMOTE_UNTIL:-20}
min_left=${FEMU_REMOTE_MIN_MINUTES:-30}
mem=${FEMU_REMOTE_MEM:-32G}
slots=${FEMU_REMOTE_SLOTS:-2}

now_h=$(date +%H | sed 's/^0//')
now_m=$(date +%M | sed 's/^0//')
left=$(( (until_h - now_h) * 60 - now_m ))
if [ "$now_h" -lt "$from" ] || [ "$left" -lt "$min_left" ]; then
  echo "run-mutation-remote: outside Ubuntu window (${from}:00-${until_h}:00, >=${min_left}m left); run on Mac" >&2
  exit 75
fi
# Also requires the user's daily go-ahead (do not use after 09:00 until confirmed). Recorded via
# `date -Idate > /private/tmp/femu-ubuntu-ok` (overridable with FEMU_REMOTE_OK_FILE).
ok_file=${FEMU_REMOTE_OK_FILE:-/private/tmp/femu-ubuntu-ok}
if [ "$(cat "$ok_file" 2>/dev/null)" != "$(date -Idate)" ]; then
  echo "run-mutation-remote: daily Ubuntu approval not recorded (${ok_file}); run on Mac" >&2
  exit 75
fi
if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" true 2>/dev/null; then
  echo "run-mutation-remote: cannot connect to ${host}; run on Mac" >&2
  exit 75
fi

# Extract --out value and use a fixed remote filename; replace -j with remote -j 16.
out=""
args=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-j" ]; then prev=""; continue; fi
  if [ "$a" = "-j" ]; then prev="-j"; continue; fi
  case "$a" in -j[0-9]*) prev=$a; continue ;; esac
  if [ "$prev" = "--out" ]; then
    out=$a
    a=mut-out.json
  fi
  case "$a" in *\'*) echo "run-mutation-remote: single quote not allowed in arg: $a" >&2; exit 2 ;; esac
  args="$args '$a'"
  prev=$a
done

name=$(basename "$(pwd)")
# Concurrent runs from the same worktree collide on the remote dir and build/ (2026-12-10). Place an owner marker
# (.femu-remote-lock/owner with Mac hostname and PID); if busy, fall back to <name>-2, -3, ... Reclaim if owner is dead.
me="$(hostname -s):$$"
lock=.femu-remote-lock
remote_dir=""
i=1
while [ "$i" -le 8 ]; do
  cand="work/femu-offload/trees/$name"
  [ "$i" -gt 1 ] && cand="$cand-$i"
  # Acquire atomically via mkdir; if held, inspect owner and reclaim if dead on this Mac.
  if ssh -o BatchMode=yes "$host" "mkdir -p '$cand' && mkdir '$cand/$lock' 2>/dev/null && echo '$me' > '$cand/$lock/owner'"; then
    remote_dir=$cand
    break
  fi
  holder=$(ssh -o BatchMode=yes "$host" "cat '$cand/$lock/owner' 2>/dev/null" || true)
  if [ "${holder%%:*}" = "$(hostname -s)" ] && ! kill -0 "${holder##*:}" 2>/dev/null; then
    ssh -o BatchMode=yes "$host" "rm -rf '$cand/$lock'"
    continue
  fi
  i=$((i + 1))
done
if [ -z "$remote_dir" ]; then
  echo "run-mutation-remote: all 8 remote slots for this worktree are busy; run on Mac" >&2
  exit 75
fi
release_remote() {
  ssh -o BatchMode=yes "$host" "rm -rf '$remote_dir/$lock'" 2>/dev/null || true
}
# Dropping ssh alone does not stop the remote run (2026-12-10). Send TERM to the remote timeout's process group
# (GNU timeout leads its own group containing all descendants) before clearing the lock.
stop_remote() {
  ssh -o BatchMode=yes "$host" "p=\$(cat '$remote_dir/$lock/pid' 2>/dev/null) && [ -n \"\$p\" ] && kill -TERM -- -\$p" 2>/dev/null || true
  [ -n "${ssh_pid:-}" ] && kill "$ssh_pid" 2>/dev/null || true
}
trap release_remote EXIT
trap 'stop_remote; release_remote; trap - EXIT; exit 130' INT
trap 'stop_remote; release_remote; trap - EXIT; exit 143' TERM
# Sync the working tree including uncommitted edits, excluding .gitignore targets, build/, docs.local/, and .git.
# Remote build/ persists for incremental rebuilds. Use --checksum without preserving mtimes: copying Mac mtimes made
# locally edited files look older than an earlier remote build, causing make to skip rebuilding (2026-12-10, RTDB-12).
rsync -rlpD --checksum --delete --exclude=/build/ --exclude=/docs.local/ --exclude=/.git --exclude=/mut-out.json --exclude=/.femu-remote-lock \
  --filter=':- .gitignore' ./ "$host:$remote_dir/"

secs=$(( left * 60 ))
started=$(date +%s)
echo "run-mutation-remote: running at ${host}:${remote_dir} (limit ${left}m, mem ${mem})" >&2
rc=0
# Run ssh in background and wait so TERM is handled promptly.
ssh -n -o BatchMode=yes "$host" "cd '$remote_dir' && export PATH=\$HOME/work/femu-offload/tmtc-src/build:\$PATH TMT_REAL_CC=/usr/bin/clang FEMU_MUT_SLOT_DIR=\$HOME/work/femu-offload/slots FEMU_MUT_SLOTS=$slots FEMU_MUT_MAX_LOAD=48 FEMU_MUT_NO_SANITIZER=${FEMU_MUT_NO_SANITIZER:-0} && rm -f mut-out.json && echo \$\$ > '$lock/pid' && FEMU_MUT_MEMORY_MAX=$mem exec timeout --signal=TERM --kill-after=60 $secs sh scripts/run-mutation.sh -j 16 $args" &
ssh_pid=$!
wait "$ssh_pid" || rc=$?
if [ -n "$out" ]; then
  if scp -q "$host:$remote_dir/mut-out.json" "$out" 2>/dev/null; then
    echo "run-mutation-remote: copied result to $out" >&2
  else
    echo "run-mutation-remote: result file missing (rc=$rc)" >&2
  fi
fi
# tmtc writes partial output when interrupted; never treat incomplete runs as complete.
if [ -n "$out" ] && [ -f "$out" ] && ! python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1])).get("evaluation") != "complete")' "$out" 2>/dev/null; then
  echo "run-mutation-remote: result is incomplete (evaluation != complete); rerun the remainder" >&2
  if ssh -n -o BatchMode=yes "$host" "journalctl --user --since '@${started}' --no-pager 2>/dev/null | grep -q 'scope: Failed with result .oom-kill'" 2>/dev/null; then
    echo "run-mutation-remote: a scope was OOM-killed under the memory limit (${mem})" >&2
  fi
  [ "$rc" = 0 ] && rc=1
fi
[ "$rc" = 124 ] && echo "run-mutation-remote: stopped at ${until_h}:00; run remainder on Mac" >&2
exit "$rc"
