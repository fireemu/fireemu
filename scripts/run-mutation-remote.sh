#!/bin/sh
# ミューテーションテスト（scripts/run-mutation.sh）を、Ubuntu機（ssh名 ubuntu、32コア）で走らせる。引数はrun-mutation.shと同じ。
# Macの共有の枠（2本）の順番待ちと、Macの過負荷を避けるため（2026-12-10、Macはload 60〜70、1本1時間超で3本待ち）。
#
# 使い方: sh scripts/run-mutation-remote.sh --format json --out <Mac側の出力先.json> [tmtc analyzeの引数...]
#   - 今のworktreeの中身（gitの追跡ファイルと、未コミットの変更・未追跡のファイル。build/とdocs.local/は除く）を
#     Ubuntu機の ~/work/femu-offload/trees/<worktree名> へ写し、そこでrun-mutation.shを流す。
#   - --out に渡したパスと同じ名前の結果を、終わったらMacの同じパスへ持ち帰る（Ubuntu側では trees/<名>/mut-out.json）。
#   - 使ってよいのは日中だけ（利用者の決定）。FEMU_REMOTE_FROM（既定9）時から FEMU_REMOTE_UNTIL（既定20）時まで。
#     終わりの時刻を過ぎたら実行を止める（timeoutで残り時間を上限にする）。開始時刻より前、または終わりまで
#     FEMU_REMOTE_MIN_MINUTES（既定30）分を切っていたら始めず、終了コード75を返す（呼び出し側はMacで流す）。
#   - Ubuntu側はsystemd-runのscopeでメモリ上限（FEMU_REMOTE_MEM、既定24G）とswapなしで走らせる。
#     Ubuntu側の枠は FEMU_REMOTE_SLOTS（既定2）本。1本が-j 16で走る。Ubuntu機は利用者のほかの作業（vitest、
#     Firebaseエミュレータ、ブラウザ）と共有なので、load averageが48を超えている間は始めずに待つ。
#   - Ubuntu機に届かないときは終了コード75（Macで流す）。
# Linuxの結果はMacと同じ判定になることを確かめてある（2026-12-10、femu_auth_view.cとfemu_storage_quota.cの105変異。
# ASanの再判定を含めて一致したのは、scripts/tmt-sanitizer-test.shで同時実行を絞ってから）。
set -eu
cd "$(dirname "$0")/.."
host=${FEMU_REMOTE_HOST:-ubuntu}
from=${FEMU_REMOTE_FROM:-9}
until_h=${FEMU_REMOTE_UNTIL:-20}
min_left=${FEMU_REMOTE_MIN_MINUTES:-30}
mem=${FEMU_REMOTE_MEM:-24G}
slots=${FEMU_REMOTE_SLOTS:-2}

now_h=$(date +%H | sed 's/^0//')
now_m=$(date +%M | sed 's/^0//')
left=$(( (until_h - now_h) * 60 - now_m ))
if [ "$now_h" -lt "$from" ] || [ "$left" -lt "$min_left" ]; then
  echo "run-mutation-remote: Ubuntu機を使える時間（${from}時〜${until_h}時、残り${min_left}分以上）ではない。Macで流すこと" >&2
  exit 75
fi
if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" true 2>/dev/null; then
  echo "run-mutation-remote: ${host}に接続できない。Macで流すこと" >&2
  exit 75
fi

# --out の値を取り出し、Ubuntu側では固定の名前にする。-j はUbuntu側の-j 16に置き換える。
out=""
args=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-j" ]; then prev=""; continue; fi
  if [ "$a" = "-j" ]; then prev="-j"; continue; fi
  case "$a" in -j[0-9]*) prev=$a; continue ;; esac
  if [ "$prev" = "--out" ]; then
    out=$a
    a=mut-out.json
  fi
  case "$a" in *\'*) echo "run-mutation-remote: 引数に'は使えない: $a" >&2; exit 2 ;; esac
  args="$args '$a'"
  prev=$a
done

name=$(basename "$(pwd)")
remote_dir="work/femu-offload/trees/$name"
ssh -o BatchMode=yes "$host" "mkdir -p '$remote_dir'"
# 作業ツリーをそのまま送る（未コミットの変更も含む）。.gitignoreの対象、build/、docs.local/、.gitは送らない。
# 向こうのbuild/は残すので、2回目からは差分ビルドになる。
rsync -a --delete --exclude=/build/ --exclude=/docs.local/ --exclude=/.git --exclude=/mut-out.json \
  --filter=':- .gitignore' ./ "$host:$remote_dir/"

secs=$(( left * 60 ))
echo "run-mutation-remote: ${host}:${remote_dir} で実行する（上限${left}分、メモリ${mem}）" >&2
rc=0
ssh -o BatchMode=yes "$host" "cd '$remote_dir' && export PATH=\$HOME/work/femu-offload/tmtc-src/build:\$PATH TMT_REAL_CC=/usr/bin/clang FEMU_MUT_SLOT_DIR=\$HOME/work/femu-offload/slots FEMU_MUT_SLOTS=$slots FEMU_MUT_MAX_LOAD=48 && rm -f mut-out.json && timeout --signal=TERM --kill-after=60 $secs systemd-run --user --scope -q -p MemoryMax=$mem -p MemorySwapMax=0 sh scripts/run-mutation.sh -j 16 $args" || rc=$?
if [ -n "$out" ]; then
  if scp -q "$host:$remote_dir/mut-out.json" "$out" 2>/dev/null; then
    echo "run-mutation-remote: 結果を $out に持ち帰った" >&2
  else
    echo "run-mutation-remote: 結果のファイルが無い（rc=$rc）" >&2
  fi
fi
[ "$rc" = 124 ] && echo "run-mutation-remote: ${until_h}時を過ぎたので止めた。残りはMacで流すこと" >&2
exit "$rc"
