#!/bin/sh
# Compare femu_parse_f64 / femu_parse_f32 bit-for-bit against Rust str::parse::<f64> / <f32> (exits non-zero on any mismatch).
# Builds the C side with ASan and UBSan. Inputs come from test/dec2flt_cases.py (rounding midpoints, boundaries, literature
# hard cases, macOS abort inputs) and test/dec2flt_diff.c gen (random digit strings, RTDB generator distribution, near-representable
# values, syntax perturbations).
#
# Usage: sh scripts/dec2flt-diff.sh [random count (default 1000000)] [midpoint count (default 100000)] [seed (default 1)]
# Streams while comparing so memory stays small regardless of count (Python holds midpoint chunks of 200k at a time).
set -eu
cd "$(dirname "$0")/.."
count=${1:-1000000}
cases=${2:-100000}
seed=${3:-1}
case "$count" in *[!0-9]*) echo "invalid random count: $count" >&2; exit 2 ;; esac
cc=cc
[ -x /usr/bin/clang ] && cc=/usr/bin/clang
out=build/dec2flt
mkdir -p "$out"
cargo build --target-dir "$out/target" --quiet --release --locked -j 2 --manifest-path tools/dec2flt-oracle/Cargo.toml
oracle=$out/target/release/femu-dec2flt-oracle
"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Inative/runtime -Inative/base test/dec2flt_diff.c native/base/femu_dec2flt.c -o "$out/diff"
# POSIX pipelines report only the last status. Require both upstream success markers too.
tmp=$(mktemp -d "$out/run.XXXXXXXX")
trap 'rm -rf "$tmp"' 0
compare() {
  expected=$1
  shift
  rm -f "$tmp/generated" "$tmp/parsed"
  { "$@" && : >"$tmp/generated"; } |
    { "$oracle" && : >"$tmp/parsed"; } |
    "$out/diff" check --expected "$expected"
  [ -f "$tmp/generated" ] || { echo "dec2flt generator failed" >&2; exit 1; }
  [ -f "$tmp/parsed" ] || { echo "dec2flt oracle failed" >&2; exit 1; }
}
compare "$count" "$out/diff" gen "$seed" "$count"
part=0
while [ "$cases" -gt 0 ]; do
  n=$cases
  [ "$n" -gt 200000 ] && n=200000
  python3 -B test/dec2flt_cases.py "$((seed * 1000 + part))" "$n" >"$tmp/cases"
  # The requested number controls sampling. Each midpoint yields several variants.
  lines=$(wc -l <"$tmp/cases")
  compare "$((lines))" cat "$tmp/cases"
  cases=$((cases - n))
  part=$((part + 1))
done
