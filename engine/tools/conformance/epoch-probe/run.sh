#!/bin/sh
# Differential probe checking what ID tokens issued before a reset/restore return from lookup, Firestore, and Cloud Storage
# afterward, running identical steps against the reference daemon (fireemu exec) and C build (tools/conformance/femu-exec).
#
# Usage:
#   sh tools/conformance/epoch-probe/run.sh ref <out-dir>   reference (FIREEMU_REF_BIN, default:
#                                                           ~/work/firebase-emulator/target/debug/fireemu)
#   sh tools/conformance/epoch-probe/run.sh c <out-dir>     C build (select binary via FEMU_CLI)
#   python3 tools/conformance/epoch-probe/table.py <out-dir>               render table
#   python3 tools/conformance/epoch-probe/table.py tools/conformance/epoch-probe/reference <out-dir>
#                                                           print only rows differing from reference (2026-12-10)
# Scenarios are scope:op:account (scope: default, default_tenant, session, session_tenant; op: reset, restore;
# account: recreate, gone) and tenant:<same|deleted|never>:-. Filter with PROBE_SCENARIOS.
# Runs all 4 configurations (strict/emulator x signed/unsigned). Never outputs tokens (only status codes, kid, and epoch
# claim presence). The C build lacks named sessions, so session and session_tenant rows differ from the reference.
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
scenarios="${PROBE_SCENARIOS:-}"
if [ -z "$scenarios" ]; then
  for scope in default default_tenant session session_tenant; do
    for op in reset restore; do
      for acct in recreate gone; do
        scenarios="$scenarios $scope:$op:$acct"
      done
    done
  done
  scenarios="$scenarios tenant:same:- tenant:deleted:- tenant:never:-"
fi
status=0
for prof in strict emulator; do
  for sig in signed unsigned; do
    cfg=$out/cfg-$prof-$sig.json
    if [ "$sig" = signed ]; then signing=',"idTokenSigning":"session-rsa"'; else signing=''; fi
    printf '{"schemaVersion":1,"profile":"%s","rules":{"source":"%s/firestore.rules"},"storage":{"rules":"%s/storage.rules"},"auth":{"apiKeys":["fake-api-key"]%s}}\n' \
      "$prof" "$here" "$here" "$signing" > "$cfg"
    res=$out/$prof-$sig.jsonl
    rm -f "$res"
    # shellcheck disable=SC2086
    timeout 600 "$bin" exec --config "$cfg" $extra --project demo-probe --only auth,firestore,storage \
      --http-port 0 --firestore-port 0 --storage-port 0 --hub-port 0 --logging-port 0 \
      -- python3 -I "$here/epoch_probe.py" "$res" $scenarios > "$out/$prof-$sig.log" 2>&1
    rc=$?
    echo "$prof-$sig exit=$rc"
    [ "$rc" -eq 0 ] || status=1
  done
done
exit "$status"
