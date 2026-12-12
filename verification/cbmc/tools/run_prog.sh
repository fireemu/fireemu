#!/bin/bash
# CBMC 6.11の誤変換（構造体配列のメンバへのポインタを記号的な添字で作って読むと、無関係なバイトを読む）の形が、
# 登録済みハーネスの中間表現に現れていないかを調べる。SATは解かず、--program-onlyの出力に scan.py と scan2.py を掛ける。
# 使い方: bash verification/cbmc/tools/run_prog.sh [出力先ディレクトリ]
# 検出が0件なら終了コード0。1件以上なら1（scan.py・scan2.pyの出力に場所が出る）。
# 陽性対照: PS-4のack_indexハーネスを構造体配列（entry_t entries[3]）に戻した版で scan.py が179件を検出した（2026-12-10）。
set -u
repo=$(cd "$(dirname "$0")/../../.." && pwd)
out=${1:-$(mktemp -d "${TMPDIR:-/tmp}/cbmc-prog.XXXXXX")}
mkdir -p "$out/prog"
cd "$repo" || exit 2
[ -x /usr/bin/clang ] && export PATH="/usr/bin:$PATH"
COMMON_FLAGS="--bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null"
INC_FLAGS="-Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated -Inative/store -Inative/json -Inative/json/generated -Inative/crypto -Inative/crypto/generated -Inative/io -Inative/wire -Inative/wire/generated -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated -Inative/services -Inative/services/generated -Inative/functions -Inative/functions/generated -Inative/pubsub -Inative/rtdb"
LIST=$out/jobs.txt
: > "$LIST"
harness() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$4" "$5" >> "$LIST"; }
eval "$(sed -n '/^# femu-registry-begin/,/^# femu-registry-end/p' scripts/verify-cbmc.sh)"
run_one() {
  IFS=$'\t' read -r src fn cpp args <<< "$1"
  # shellcheck disable=SC2086
  timeout 600 cbmc $COMMON_FLAGS $INC_FLAGS $cpp $args --function "$fn" "$src" --program-only > "$out/prog/$fn.ssa" 2>&1
  echo "$fn rc=$? $(wc -c < "$out/prog/$fn.ssa")B"
}
export -f run_one
export out COMMON_FLAGS INC_FLAGS PATH
# xargs -Iは置き換える文字列が255バイトまで（BSD）で、長い行のハーネスを黙って飛ばしていた（2026-12-10、UI-1が
# 7件の欠落を発見）。-n 1で引数として渡す。全部のハーネスが出力を残し、rc=0で終わったことも確かめる。
tr '\n' '\0' < "$LIST" | xargs -0 -n 1 -P "${CBMC_PROG_JOBS:-4}" bash -c 'run_one "$1"' _ > "$out/jobs.log"
cat "$out/jobs.log"
want=$(wc -l < "$LIST" | tr -d ' ')
done_ok=$(grep -c ' rc=0 ' "$out/jobs.log")
if [ "$done_ok" -ne "$want" ]; then
  echo "run_prog: ${want}件のハーネスのうち、rc=0で終わったのは${done_ok}件" >&2
  exit 1
fi
# scan.py は疑わしい行に SUS を付ける（ok の行は無害な掛け算の添字）。scan2.py は出力の1行が1件の検出。
if ! python3 -I "$repo/verification/cbmc/tools/scan.py" "$out"/prog/*.ssa > "$out/scan.tsv"; then
  echo "run_prog: scan.py failed" >&2
  exit 2
fi
if ! python3 -I "$repo/verification/cbmc/tools/scan2.py" "$out"/prog/*.ssa > "$out/scan2.tsv"; then
  echo "run_prog: scan2.py failed" >&2
  exit 2
fi
sus=$(grep -c "	SUS	" "$out/scan.tsv")
direct=$(wc -l < "$out/scan2.tsv" | tr -d ' ')
echo "scan.py SUS: $sus、scan2.py: $direct（詳細は $out/scan.tsv と $out/scan2.tsv）"
grep "	SUS	" "$out/scan.tsv"
cat "$out/scan2.tsv"
[ "$sus" -eq 0 ] && [ "$direct" -eq 0 ]
