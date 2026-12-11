#!/bin/sh
# 参照実装の適合テストを、このチェックアウトのfemu_cliに対して1本実行する。
# 適合テストは固定ポートを使うので、複数のworktreeから同時に走らせると衝突する。全worktreeで共有する
# ロックを取ってから実行し、他の実行が終わるまで待つ（既定で最長30分）。
#
# 使い方: tools/conformance/run-check.sh <pnpmのスクリプト名>   例: check, auth-probe:check, firestore:check
set -eu
[ $# -eq 1 ] || { echo "usage: $0 <script>" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
reference=${FEMU_REFERENCE_DIR:-$HOME/work/firebase-emulator}
lock=${FEMU_CONFORMANCE_LOCK:-/private/tmp/femu-conformance.lock}
waited=0
until mkdir "$lock" 2>/dev/null; do
  holder=$(cat "$lock/pid" 2>/dev/null || echo "")
  if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
    # 持ち主がもういないロックは回収する。
    rm -rf "$lock"
    continue
  fi
  [ "$waited" -lt 1800 ] || { echo "run-check: ロックを30分待っても取れなかった（保持者PID ${holder:-不明}）" >&2; exit 1; }
  sleep 5
  waited=$((waited + 5))
done
echo $$ > "$lock/pid"
trap 'rm -rf "$lock"' EXIT INT TERM
if [ "$1" = storage-probe:check ]; then
  sh "$here/storage-probe-check.sh" "$reference"
  exit $?
fi
cd "$reference/conformance"
FIREEMU_BIN="$here/femu-exec" pnpm run "$1"
