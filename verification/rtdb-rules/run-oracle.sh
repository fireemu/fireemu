#!/bin/sh
# Run only the RTDB Rules differential oracle (tools/diff-oracle/src/rtdb_rules.rs) against this worktree's sources.
#
# tools/diff-oracle/Cargo.toml references the reference implementation via a relative path (../../../firebase-emulator),
# so it cannot be built directly from a worktree under .claude/worktrees/ (scripts/run-diff-test.sh uses the main checkout's
# oracle and stops if the worktree modified oracle sources). This script copies the oracle sources into a working directory,
# symlinks the reference implementation next to it, and builds there without touching the worktree's build/
# (run `make build/femu_cli` first).
#
#   sh verification/rtdb-rules/run-oracle.sh <work-dir> [reference-checkout]
#
# Set FEMU_ORACLE_MODE=diff to run all oracle checks (same as make diff-test); default is rtdb-rules.
# FEMU_RTDB_RULES_SCALE (case count multiplier), FEMU_RTDB_RULES_SEED (RNG seed), FEMU_RTDB_RULES_TEXTS=1 (counts per rejection message).
set -eu
cd "$(dirname "$0")/../.."
root=$(pwd)
work=${1:?specify work directory}
reference=${2:-$HOME/work/firebase-emulator}
test -d "$reference/crates" || { echo "run-oracle: reference implementation not found: $reference" >&2; exit 1; }
test -x "$root/build/femu_cli" || { echo "run-oracle: build/femu_cli not found (run make build/femu_cli)" >&2; exit 1; }
mkdir -p "$work/tree/tools/diff-oracle"
rm -rf "$work/tree/tools/diff-oracle/src"
cp -R "$root/tools/diff-oracle/src" "$work/tree/tools/diff-oracle/src"
cp "$root/tools/diff-oracle/Cargo.toml" "$root/tools/diff-oracle/Cargo.lock" "$work/tree/tools/diff-oracle/"
ln -sfn "$reference" "$work/firebase-emulator"
CARGO_TARGET_DIR="$work/target" cargo run --release --manifest-path "$work/tree/tools/diff-oracle/Cargo.toml" -- "${FEMU_ORACLE_MODE:-rtdb-rules}" "$root/build/femu_cli"
