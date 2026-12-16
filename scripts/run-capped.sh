#!/bin/sh
# Run one command and stop it when its resident memory passes a limit. A mutant can allocate without end, and
# macOS does not enforce ulimit -v, so the size is sampled; the command is the only process this ever stops.
# Usage: sh scripts/run-capped.sh MEBIBYTES COMMAND [ARGUMENT...]
# Exits with the command's status, or 99 when the limit was passed.
set -eu
limit=$(($1 * 1024)); shift
"$@" &
child=$!
# A shell does not pass on a signal to a background command.
trap 'kill "$child" 2>/dev/null || true; exit 143' TERM INT
over=0
while size=$(ps -o rss= -p "$child") && [ -n "$size" ]; do
  # A finished command that has not been waited for has size 0.
  [ "$size" -gt 0 ] || break
  if [ "$size" -gt "$limit" ]; then over=1; kill -KILL "$child"; break; fi
  sleep 0.05
done
status=0
wait "$child" || status=$?
[ "$over" = 0 ] || { echo "run-capped: stopped at $size KiB" >&2; exit 99; }
exit "$status"
