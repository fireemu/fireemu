#!/bin/sh
# Run the stock probe under the shared fixed-port lock.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
reference=$(cd "${1:?reference checkout}" && pwd)
if [ -z "${FEMU_CONFORMANCE_ACTIVE_LOCK:-}" ]; then
  export FEMU_REFERENCE_DIR="$reference"
  exec sh "$here/run-check.sh" storage-probe:check
fi
binary="$here/femu-exec"
evidence=${FEMU_STORAGE_PROBE_EVIDENCE:-$here/../../build/conformance/storage-probe}
mkdir -p "$evidence"
evidence=$(cd "$evidence" && pwd)
run=$(mktemp -d "$evidence/run.XXXXXXXX")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

revision=$(git -C "$reference" rev-parse HEAD)
printf '%s\n' "$revision" > "$run/reference-commit"
git -C "$reference" archive -o "$scratch/reference.tar" "$revision" \
  conformance docs README.md crates/fireemu/src/capabilities.json
tar -xf "$scratch/reference.tar" -C "$scratch"
suite="$scratch/conformance"
ln -s "$reference/conformance/node_modules" "$suite/node_modules"
cp "$suite/storage-matrix.json" "$suite/storage-probe.fireemu.json" "$run/"

code=0
(cd "$suite" && FIREEMU_BIN="$binary" pnpm run storage-probe:check) > "$run/stock.log" 2>&1 || code=$?
printf '%s\n' "$code" > "$run/stock.exit"
cat "$run/stock.log"
printf 'storage-probe evidence: %s\n' "$run"
observed="$suite/.runs/storage-probe/check.json"
if [ -f "$observed" ]; then cp "$observed" "$run/observed.json"; fi
node "$here/storage-probe-audit.mjs" "$run" "$code"
