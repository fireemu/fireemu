#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

ITERS=${1:-500000}
echo "=== Running Head-to-Head Benchmark ($ITERS iterations, median of 3 rounds) ==="
for round in 1 2 3; do
  echo "--- Round $round ---"
  cargo run --quiet --release --manifest-path tools/diff-oracle/Cargo.toml -- bench ./build/femu_cli "$ITERS"
  ./build/femu_cli bench "$ITERS"
done
