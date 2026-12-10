#!/bin/sh
# 署名しない模擬トークン（alg none）を、自プロジェクト・別プロジェクトのaudでCloud StorageとFirestoreに送り、
# 参照実装のdaemonとC版の答え（状態コードと本文）を比べる。strict・emulatorの2構成（どちらも署名しないセッション）。
#
# 使い方:
#   sh tools/conformance/epoch-probe/aud-run.sh ref <出力先>   参照実装（FIREEMU_REF_BIN、既定は
#                                                             ~/work/firebase-emulator/target/debug/fireemu）
#   sh tools/conformance/epoch-probe/aud-run.sh c <出力先>     C版（FEMU_CLIでバイナリを選ぶ）
# 出力は <出力先>/<profile>.jsonl（状態コードと、エラーのときの文言だけ。トークンや本文は書かない）。
# 参照の記録（2026-12-10）は reference/aud-<profile>.jsonl。`cmp reference/aud-emulator.jsonl <出力先>/emulator.jsonl`
# で比べる。emulatorプロファイルの参照は、別プロジェクトのaudの模擬トークンをStorageで受け付ける
# （storage.rs 2753-2760: audを読まないfirebase-tools 15.28.2に合わせ、模擬トークンの検査をそのaudに対して行う）。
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
