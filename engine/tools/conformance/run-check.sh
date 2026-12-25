#!/bin/sh
# Serialize the reference's fixed-port conformance commands across worktrees.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
locker="$here/conformance_lock.py"
reference=${FEMU_REFERENCE_DIR:-$HOME/work/firebase-emulator}
if [ "${1:-}" = -- ] && [ $# -gt 1 ]; then
  exec python3 "$locker" "$@"
fi
[ $# -eq 1 ] || { echo "usage: $0 <script> | -- <command> [args...] | --migrate-lock" >&2; exit 2; }
case "$1" in
  --migrate-lock)
    exec python3 "$locker" "$1"
    ;;
  storage-probe:check)
    exec python3 "$locker" -- sh "$here/storage-probe-check.sh" "$reference"
    ;;
  *)
    cd "$reference/conformance"
    export FIREEMU_BIN="$here/femu-exec"
    exec python3 "$locker" -- pnpm run "$1"
    ;;
esac
