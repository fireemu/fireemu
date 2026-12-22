#!/bin/sh
# Verify that the reference binary used for differential testing is not older than HEAD of the reference checkout.
# Comparing against a stale binary makes fixes in the reference look like C bugs (2026-12-14, storage_793_list).
# Usage: sh scripts/check-reference-fresh.sh <reference checkout> <fireemu binary>
# Set FEMU_REFERENCE_ALLOW_STALE=1 to intentionally compare against an older binary.
set -eu
repo=${1:?usage: check-reference-fresh.sh <reference checkout> <fireemu binary>}
bin=${2:?usage: check-reference-fresh.sh <reference checkout> <fireemu binary>}
test -x "$bin" || { echo "check-reference-fresh: $bin not found" >&2; exit 1; }
head_time=$(git -C "$repo" log -1 --format=%ct HEAD)
# GNU stat first: its -f is another option, which prints a file system report and fails.
bin_time=$(stat -c %Y "$bin" 2>/dev/null || stat -f %m "$bin")
if [ "$bin_time" -lt "$head_time" ]; then
  msg="check-reference-fresh: $bin is older than reference checkout HEAD ($(git -C "$repo" describe --tags --always), $(git -C "$repo" log -1 --format=%cd --date=iso HEAD)). Rebuild with cargo build --bin fireemu"
  if [ "${FEMU_REFERENCE_ALLOW_STALE:-0}" = 1 ]; then echo "$msg (continuing because FEMU_REFERENCE_ALLOW_STALE=1)" >&2; exit 0; fi
  echo "$msg" >&2
  exit 1
fi
