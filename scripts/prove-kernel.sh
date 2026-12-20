#!/bin/sh
# Usage: sh scripts/prove-kernel.sh [--translate-only] <label>...
#
# Prove only the named PAL kernels with the exact same flags and checks as verify-pal.sh (PAL diagnostics, include
# names, dependency module planning, trust across matching contracts). Also registers dependency kernels (included files
# and kernels proving contracts requested during planning). Exits non-zero if any named kernel fails.
#
# - Leaves verify-pal.sh and verify-lib.sh untouched (their contents are part of the cache key). Runs a registry-filtered
#   copy under build/ with $0 set to scripts/verify-pal.sh so dependency kernels can reuse build/pal-proof/*.ok stamps.
# - Named kernels never reuse stamps (removed from FEMU_TRUSTED_STAMPS); they always run F*, which checks .checked reuse
#   by generated module content. Mutated sources yield different modules and cannot inherit prior success.
# - Usable as tmtc --test-cmd (tmtc creates a copy per mutant and runs this at its root). Pass --translate-only to
#   --build-cmd so mutants rejected by PAL are classified as unbuildable rather than proof failures.
# - Exit codes: 0 proved, 1 F* rejected the proof (log has `* Error N`), 3 inconclusive/other failure (memory watchdog,
#   tool bug, gate rejection, etc.), 2 usage error. With tmtc 0.21.0+, --test-killed-exit 1 separates exit 3 as error.
#   Concurrency is governed by FEMU_VERIFY_JOBS (F* per copy) times tmtc -j.
set -eu
# Default to at most 2 F* jobs per slot; otherwise verify-pal.sh picks from CPU count (12 on an 18-core Mac), bypassing slots.
FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-2}
export FEMU_VERIFY_JOBS
cd "$(dirname "$0")/.."
mode=""
if [ "${1:-}" = --translate-only ]; then
  mode=--translate-only
  shift
fi
if [ "$#" -eq 0 ]; then
  echo "usage: sh scripts/prove-kernel.sh [--translate-only] <label>..." >&2
  exit 2
fi
# Cap machine-wide concurrent proofs so parallel lanes do not overload the Mac (on 2026-12-18, 5 lanes ran 16 F* procs
# and load hit 85). Wait 1s between retries. lockf ties the lock to its process so crashes leave no stale lock.
# Translate-only runs are brief and uncounted. On Linux without lockf, scripts/verify-pal-remote.sh manages slots.
if [ -z "$mode" ] && [ -z "${FEMU_PROVE_SLOT_HELD:-}" ] && command -v lockf >/dev/null 2>&1; then
  slots=/private/tmp/femu-prove-slots.$(id -u)
  mkdir -p "$slots"
  while :; do
    n=0
    while [ "$n" -lt "${FEMU_PROVE_SLOTS:-8}" ]; do
      n=$((n + 1))
      held=0
      FEMU_PROVE_SLOT_HELD=$n lockf -s -k -t 0 "$slots/$n" sh scripts/prove-kernel.sh "$@" || held=$?
      [ "$held" -eq 75 ] || exit "$held"
    done
    sleep 1
  done
fi
mkdir -p build/prove-kernel build/pal-proof
work=$(mktemp -d "$PWD/build/prove-kernel/run.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'rm -rf "$work"; exit 130' INT
trap 'rm -rf "$work"; exit 143' TERM

# List of eligible stamps. If the caller passes FEMU_TRUSTED_STAMPS, select only from it.
if [ -n "${FEMU_TRUSTED_STAMPS:-}" ]; then
  cp "$FEMU_TRUSTED_STAMPS" "$work/stamps.all"
else
  find build/pal-proof -maxdepth 1 -name '*.ok' -type f | sed 's|.*/||' | LC_ALL=C sort > "$work/stamps.all"
fi

added=""
round=0
while :; do
  round=$((round + 1))
  # shellcheck disable=SC2086
  python3 -I scripts/prove-kernel.py select scripts/verify-pal.sh "$work/verify-pal.sh" "$work/stamps.all" \
    "$work/stamps" "$@" $added $mode > "$work/selected"
  sed 's/^/[prove-kernel] /' "$work/selected"
  set +e
  FEMU_TRUSTED_STAMPS="$work/stamps" sh -c ". '$work/verify-pal.sh'" scripts/verify-pal.sh > "$work/log" 2>&1
  rc=$?
  set -e
  cat "$work/log"
  if [ -n "$mode" ]; then
    exit "$rc"
  fi
  # If planning requests a contract from a kernel absent in the copy, add it and retry (cheap since it runs before scheduling).
  need=$(sed -n 's/.*: no registered kernel proves this contract of \([A-Za-z0-9_]*\).*/\1/p' "$work/log" | LC_ALL=C sort -u)
  if [ "$rc" -eq 0 ] || [ -z "$need" ] || [ "$round" -ge 4 ] || grep -q '^\[pal [0-9]*\]' "$work/log"; then
    break
  fi
  for fn in $need; do
    added="$added --add $fn"
  done
  echo "[prove-kernel] adding the kernels that prove:$added"
done

# Check verdicts for named kernels (failing a dependency also exits non-zero, matching verify-pal).
# Print the first failure line (F* error number or gate rejection) to stderr. tmtc --trial-stderr records this tail so
# contract failures (Error 19: assertion failed, etc.) can later be separated from type or translation failures.
status=0
reason=$(grep -m1 -E '\* Error [0-9]+|^\[pal\] |error:' "$work/log" | cut -c1-240 || true)
for label do
  if ! grep -Eq "^\[pal [0-9]+\] ${label} +OK " "$work/log"; then
    echo "[prove-kernel] ${label}: NOT PROVED${reason:+ ($reason)}" >&2
    status=1
  fi
done
if [ "$rc" -ne 0 ]; then
  status=1
fi
if [ "$status" -ne 0 ] && ! grep -Eq '^\* Error [0-9]+' "$work/log"; then
  status=3
fi
exit "$status"
