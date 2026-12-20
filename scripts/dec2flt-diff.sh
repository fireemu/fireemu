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
cc=cc
[ -x /usr/bin/clang ] && cc=/usr/bin/clang
out=build/dec2flt
mkdir -p "$out"
cargo build --quiet --release --locked -j 2 --manifest-path tools/dec2flt-oracle/Cargo.toml
oracle=tools/dec2flt-oracle/target/release/femu-dec2flt-oracle
"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Inative/runtime -Inative/base test/dec2flt_diff.c native/base/femu_dec2flt.c -o "$out/diff"
"$out/diff" gen "$seed" "$count" | "$oracle" | "$out/diff" check
part=0
while [ "$cases" -gt 0 ]; do
  n=$cases
  [ "$n" -gt 200000 ] && n=200000
  python3 -B test/dec2flt_cases.py "$((seed * 1000 + part))" "$n" | "$oracle" | "$out/diff" check
  cases=$((cases - n))
  part=$((part + 1))
done
