#!/bin/sh
# pulse-superopt (https://pypi.org/project/pulse-superopt/) on the hot byte scans.
#   superopt.sh search        look for a better form of every scan; fails when a proved one exists
#   superopt.sh bench [REF]   time the callers against REF (default main); fails when one is over 10% slower
# `make verify-smt` proves the forms in the header equal (verification/pequiv.json).
# A proof says that two forms are equal, not that one is faster: take a candidate only after `bench`.
set -eu
cd "$(dirname "$0")/.."
PULSE_EQUIV_ROOT=${PULSE_EQUIV_ROOT:-$HOME/work/pulse-equiv}
export PULSE_EQUIV_ROOT
llvm=${FEMU_LLVM_BIN:-/opt/homebrew/opt/llvm@22/bin}
# The tool takes llvm-objdump from PATH only.
[ ! -x "$llvm/llvm-objdump" ] || PATH="$llvm:$PATH"

need_tool() {
  command -v pulse-opt >/dev/null 2>&1 || { echo "superopt: install it with: uv tool install pulse-superopt" >&2; exit 1; }
}

search() {
  need_tool
  found=0 scans=0
  for scan in $(sed -n 's/^static inline uint32_t \(femu_simd_[a-z0-9_]*\)(const uint8_t \*p) {$/\1/p' native/runtime/femu_simd_scan.h); do
    scans=$((scans + 1))
    out=build/superopt/$scan log=build/superopt/$scan.log
    mkdir -p build/superopt
    pulse-opt suggest native/runtime/femu_simd_scan.h --fn "$scan" --objective pareto --force --out "$out" >"$log" 2>&1 ||
      { cat "$log" >&2; exit 1; }
    if grep -q 'no strictly improving verified candidates' "$log"; then
      echo "superopt: $scan: nothing better"
    else
      found=1
      echo "superopt: $scan: candidates in $out"
      grep VERIFIED "$log" || cat "$log"
    fi
  done
  [ "$scans" -gt 0 ] || { echo "superopt: no scan found in the header" >&2; exit 1; }
  return "$found"
}

# Build bench/scan_callers.c of this tree against the product sources in $1.
build_bench() (
  cd "$1"
  make -j"${JOBS:-6}" build/femu_cli >build-bench.log 2>&1 || { tail -5 build-bench.log >&2; exit 1; }
  find build/obj -path '*/cli/*' -name '*.o' ! -name femu_cli.o >build/bench-objects.txt
  [ -s build/bench-objects.txt ] || { echo "superopt: $1 built no objects" >&2; exit 1; }
  rm -f build/bench.a
  xargs ar rcs build/bench.a <build/bench-objects.txt 2>build-bench-ar.log || { cat build-bench-ar.log >&2; exit 1; }
  # The compiler and the flags of this tree's own objects.
  recipe=$(make -n -B build/femu_cli | grep -m 1 -- ' -c ')
  # shellcheck disable=SC2046
  ${recipe%% *} -std=c11 -O3 -ffp-contract=off $(printf '%s\n' "$recipe" | tr ' ' '\n' | grep '^-[ID]') \
    "$2" build/bench.a -lz -lm -pthread -o "$3"
)

bench() {
  ref=${1:-main}
  work=$(mktemp -d "${TMPDIR:-/tmp}/femu-superopt.XXXXXX")
  trap 'rm -rf "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  mkdir "$work/old" "$work/new"
  git archive "$ref" | tar -xf - -C "$work/old"
  git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$work/new"
  build_bench "$work/old" "$PWD/bench/scan_callers.c" "$work/bench-old"
  build_bench "$work/new" "$PWD/bench/scan_callers.c" "$work/bench-new"
  python3 -B scripts/compare-benches.py "$work/bench-old" "$work/bench-new"
}

command=${1:-}
[ "$#" = 0 ] || shift
case $command in
  search | bench) "$command" "$@" ;;
  *) sed -n '2,5p' "$0" >&2; exit 2 ;;
esac
