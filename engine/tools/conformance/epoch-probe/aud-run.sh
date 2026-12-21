#!/bin/sh
# Send unsigned mock tokens (alg none) with own-project and cross-project aud to Cloud Storage and Firestore,
# comparing responses (status code and message) between the reference daemon and the C build across strict and emulator profiles (both unsigned).
#
# Usage:
#   sh tools/conformance/epoch-probe/aud-run.sh ref <out-dir>   reference (FIREEMU_REF_BIN, default:
#                                                               ~/work/firebase-emulator/target/debug/fireemu)
#   sh tools/conformance/epoch-probe/aud-run.sh c <out-dir>     C build (select binary via FEMU_CLI)
# Outputs <out-dir>/<profile>.jsonl (status codes and error messages only; no tokens or bodies).
# Reference recordings (2026-12-10) live in reference/aud-<profile>.jsonl. Compare with
# `cmp reference/aud-emulator.jsonl <out-dir>/emulator.jsonl`. In the emulator profile, the reference accepts
# cross-project aud mock tokens in Storage (storage.rs 2753-2760: matches firebase-tools 15.28.2 which skips aud checks).
set -u
side=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
if [ "$side" = ref ]; then
  bin=${FIREEMU_REF_BIN:-$HOME/work/firebase-emulator/target/debug/fireemu}
  extra=--no-config-discovery
else
  bin=$root/tools/conformance/femu-exec
  extra=""
fi
status=0
for prof in strict emulator; do
  cfg=$out/cfg-$prof.json
  printf '{"schemaVersion":1,"profile":"%s","rules":{"source":"%s/firestore.rules"},"storage":{"rules":"%s/storage.rules"},"auth":{"apiKeys":["fake-api-key"]}}\n' \
    "$prof" "$here" "$here" > "$cfg"
  # shellcheck disable=SC2086
  timeout 300 "$bin" exec --config "$cfg" $extra --project demo-probe --only auth,firestore,storage \
    --http-port 0 --firestore-port 0 --storage-port 0 --hub-port 0 --logging-port 0 \
    -- python3 -I "$here/aud_probe.py" "$out/$prof.jsonl" > "$out/$prof.log" 2>&1
  rc=$?
  echo "$prof exit=$rc"
  [ "$rc" -eq 0 ] || status=1
done
exit "$status"
