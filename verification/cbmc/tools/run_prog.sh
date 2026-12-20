#!/bin/bash
# Inspect each registered harness for known CBMC 6.11 translation issues without solving SAT.
# Usage: bash verification/cbmc/tools/run_prog.sh [output-directory]
# FEMU_CBMC_PROG_CACHE=1 can reuse clean scanner rows in a stable checkout. Hits omit SSA generation.
# The original struct-array PS-4 ack_index harness produced 179 scan.py findings on 2026-12-10.
set -u
repo=$(cd "$(dirname "$0")/../../.." && pwd)
out=${1:-$(mktemp -d "${TMPDIR:-/tmp}/cbmc-prog.XXXXXX")}
mkdir -p "$out/prog" || exit 2
cd "$repo" || exit 2
[ -x /usr/bin/clang ] && export PATH="/usr/bin:$PATH"
# Hold the directory lock through generation, both scans and final reporting. Aliases share the same inode.
exec 9< "$out" || exit 2
exec 8< "$out/prog" || exit 2
python3 -I -c '
import fcntl, sys
try:
    for fd in (9, 8):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit("run_prog: output directory is busy")
' || exit 2
# Both modes scan fresh files only. Preserve diagnostic SSA on failure without truncating pre-existing links.
run_dir=$(mktemp -d "$out/prog/.run.XXXXXX") || exit 2
save_programs() {
  local status=$?
  shopt -s nullglob
  local files=("$run_dir"/*.ssa)
  if [ "${#files[@]}" -gt 0 ]; then
    mv -f "${files[@]}" "$out/prog/" || status=2
  fi
  rmdir "$run_dir" || status=2
  exit "$status"
}
trap save_programs EXIT
COMMON_FLAGS="--bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null"
INC_FLAGS="-Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated -Inative/store -Inative/json -Inative/json/generated -Inative/crypto -Inative/crypto/generated -Inative/io -Inative/wire -Inative/wire/generated -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated -Inative/services -Inative/services/generated -Inative/functions -Inative/functions/generated -Inative/pubsub -Inative/rtdb"
LIST=$out/jobs.txt
: > "$LIST"
harness() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$4" "$5" >> "$LIST"; }
eval "$(sed -n '/^# femu-registry-begin/,/^# femu-registry-end/p' scripts/verify-cbmc.sh)"
run_one() {
  local src fn cpp args mode=${2:-run}
  IFS=$'\t' read -r src fn cpp args <<< "$1"
  # Expand the registry flags once, with the same shell rules in both modes.
  # shellcheck disable=SC2086
  set -- timeout 600 cbmc $COMMON_FLAGS $INC_FLAGS $cpp $args --function "$fn" "$src" --program-only
  if [ "$mode" = emit ]; then
    printf '%s\0' "$@" ""
    return
  fi
  "$@" > "$run_dir/$fn.ssa" 2>&1
  echo "$fn rc=$? $(wc -c < "$run_dir/$fn.ssa")B"
}
if [ "${FEMU_CBMC_PROG_CACHE:-0}" = 1 ] && [ "${FEMU_VERIFY_NOCACHE:-0}" = 0 ]; then
  while IFS= read -r row; do run_one "$row" emit; done < "$LIST" |
    python3 -I "$repo/verification/cbmc/tools/prog_cache.py" "$out" "$run_dir" 9 8 || exit $?
else
  export -f run_one
  export run_dir COMMON_FLAGS INC_FLAGS PATH
  # BSD xargs -I silently skipped seven rows longer than 255 bytes. Pass one complete record per process.
  tr '\n' '\0' < "$LIST" | xargs -0 -n 1 -P "${CBMC_PROG_JOBS:-4}" bash -c 'run_one "$1"' _ > "$out/jobs.log"
  cat "$out/jobs.log"
  want=$(wc -l < "$LIST" | tr -d ' ')
  done_ok=$(grep -c ' rc=0 ' "$out/jobs.log")
  if [ "$done_ok" -ne "$want" ]; then
    echo "run_prog: ${done_ok} of ${want} harnesses finished with rc=0" >&2
    exit 1
  fi
  if ! python3 -I "$repo/verification/cbmc/tools/scan.py" "$run_dir"/*.ssa > "$out/scan.tsv"; then
    echo "run_prog: scan.py failed" >&2
    exit 2
  fi
  if ! python3 -I "$repo/verification/cbmc/tools/scan2.py" "$run_dir"/*.ssa > "$out/scan2.tsv"; then
    echo "run_prog: scan2.py failed" >&2
    exit 2
  fi
fi
sus=$(grep -c "	SUS	" "$out/scan.tsv")
direct=$(wc -l < "$out/scan2.tsv" | tr -d ' ')
echo "scan.py SUS: $sus, scan2.py: $direct (details in $out/scan.tsv and $out/scan2.tsv)"
grep "	SUS	" "$out/scan.tsv"
cat "$out/scan2.tsv"
[ "$sus" -eq 0 ] && [ "$direct" -eq 0 ]
