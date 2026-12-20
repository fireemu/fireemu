#!/bin/sh
# Send a sequence of Auth project config requests to the reference implementation or C version and record answers.
#
# Usage: sh run.sh <ref|c> <emulator|strict|exact> <requests.json> <output-dir>
#   ref: reference binary (FIREEMU_REF, default ~/work/firebase-emulator/target/debug/fireemu)
#   c:   C build via tools/conformance/femu-exec (FEMU_CLI, default build/femu_cli)
# Output: <output-dir>/out-<ref|c>-<profile>.json
#
# Steps (when regenerating test/test_strict_auth_config_golden.inc):
#   python3 gen.py /tmp/x/requests.json
#   for p in emulator strict exact; do sh run.sh ref $p /tmp/x/requests.json /tmp/x; done
#   python3 gen_golden.py /tmp/x/requests.json /tmp/x/out-ref-<profile>.json <profile>  (concatenate the 3)
# Comparison: after sh run.sh c <profile> ..., run python3 cmp2.py out-ref-<p>.json out-c-<p>.json client.apiKey
set -u
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
side=$1; prof=$2; reqs=$3; out=$4
case $side in
  ref) BIN=${FIREEMU_REF:-$HOME/work/firebase-emulator/target/debug/fireemu} ;;
  c) BIN=$repo/tools/conformance/femu-exec; export FEMU_CLI=${FEMU_CLI:-$repo/build/femu_cli} ;;
  *) echo "run.sh: ref か c を指定する" >&2; exit 2 ;;
esac
mkdir -p "$out"
work=$(mktemp -d)
case $prof in
  emulator) printf '{"schemaVersion":1,"profile":"emulator","auth":{"apiKeys":["fake-api-key"]}}' > "$work/cfg.json" ;;
  strict) printf '{"schemaVersion":1,"profile":"strict","auth":{"apiKeys":["fake-api-key"]}}' > "$work/cfg.json" ;;
  exact) printf '{"schemaVersion":1,"profile":"strict","productionExact":true,"auth":{"apiKeys":["fake-api-key"]}}' > "$work/cfg.json" ;;
  *) echo "run.sh: emulator / strict / exact のどれか" >&2; exit 2 ;;
esac
cd "$work" || exit 1
timeout 120 "$BIN" exec --config "$work/cfg.json" --project p1 --only auth --http-port 0 \
  -- python3 "$here/probe.py" "$reqs" "$out/out-$side-$prof.json" p1 > "$work/log.txt" 2>&1
rc=$?
cd / && rm -rf "$work"
exit $rc
