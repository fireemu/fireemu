#!/bin/sh
# リセット・復元の前に発行したIDトークンが、その後にlookup・Firestore・Cloud Storageで何を返すかを、参照実装の
# daemon（fireemu exec）とC版（tools/conformance/femu-exec）で同じ手順で確かめる差分プローブ。
#
# 使い方:
#   sh tools/conformance/epoch-probe/run.sh ref <出力先>   参照実装で流す（FIREEMU_REF_BIN、既定は
#                                                         ~/work/firebase-emulator/target/debug/fireemu）
#   sh tools/conformance/epoch-probe/run.sh c <出力先>     C版で流す（FEMU_CLIでC版のバイナリを選ぶ）
#   python3 tools/conformance/epoch-probe/table.py <出力先>               表にする
#   python3 tools/conformance/epoch-probe/table.py tools/conformance/epoch-probe/reference <出力先>
#                                                         参照の記録（2026-12-10）と違う行だけを出す
# 場面は scope:op:account（scope は default・default_tenant・session・session_tenant、op は reset・restore、
# account は recreate・gone）と、tenant:<same|deleted|never>:- 。PROBE_SCENARIOS で絞れる。
# 4つの構成（strict・emulator × 署名する・しない）で流す。トークンそのものは出力しない（状態コードとkid、期の
# クレームの有無だけ）。C版には名前付きセッションがないので、session と session_tenant の行は参照とだけ一致しない。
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
