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
#   - Ubuntu側は、枠を取った後のビルドとtmtcを、systemd-runのscopeでメモリ上限（FEMU_REMOTE_MEM、既定32G。ASanの再判定は全スイート3本で約18GB、/tmpのコピーが約7GBを使い、24Gでは止められた）と
#     swapなしで走らせる（run-mutation.shのFEMU_MUT_MEMORY_MAX）。枠待ちの間はscopeに入らない。
#     Ubuntu側の枠は FEMU_REMOTE_SLOTS（既定2）本。1本が-j 16で走る。Ubuntu機は利用者のほかの作業（vitest、
#     Firebaseエミュレータ、ブラウザ）と共有なので、load averageが48を超えている間は始めずに待つ。
#   - Ubuntu機に届かないときは終了コード75（Macで流す）。
#   - 共有の処理を通る変異は、生き残るまでに全スイートを流すので1件150秒ほどかかる。変更に関係するスイートだけを
#     --test-files 'test/suites/4*.suite' のように渡すと短くなる。検出は確かなままで、生き残りが多めに出るだけ。
#     FEMU_MUT_NO_SANITIZER=1はUbuntu側にも渡る（ASanの再判定を後で、残した行だけに流すとき）。
# Linuxの結果はMacと同じ判定になることを確かめてある（2026-12-10、femu_auth_view.cとfemu_storage_quota.cの105変異。
# ASanの再判定を含めて一致したのは、scripts/tmt-sanitizer-test.shで同時実行を絞ってから）。
set -eu
cd "$(dirname "$0")/.."
host=${FEMU_REMOTE_HOST:-ubuntu}
from=${FEMU_REMOTE_FROM:-9}
until_h=${FEMU_REMOTE_UNTIL:-20}
min_left=${FEMU_REMOTE_MIN_MINUTES:-30}
mem=${FEMU_REMOTE_MEM:-32G}
slots=${FEMU_REMOTE_SLOTS:-2}

now_h=$(date +%H | sed 's/^0//')
now_m=$(date +%M | sed 's/^0//')
left=$(( (until_h - now_h) * 60 - now_m ))
if [ "$now_h" -lt "$from" ] || [ "$left" -lt "$min_left" ]; then
  echo "run-mutation-remote: Ubuntu機を使える時間（${from}時〜${until_h}時、残り${min_left}分以上）ではない。Macで流すこと" >&2
  exit 75
fi
# 時刻だけでなく、その日の利用者の起床連絡が要る（9時を過ぎても、連絡が来るまでは使わない）。調整役が連絡を受けたら
# `date -Idate > /private/tmp/femu-ubuntu-ok` で記録する（FEMU_REMOTE_OK_FILEで変えられる）。中身が今日の日付でなければ使わない。
ok_file=${FEMU_REMOTE_OK_FILE:-/private/tmp/femu-ubuntu-ok}
if [ "$(cat "$ok_file" 2>/dev/null)" != "$(date -Idate)" ]; then
  echo "run-mutation-remote: 今日はまだ利用者の起床連絡を受けていない（${ok_file}）。Macで流すこと" >&2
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
# 同じworktreeから同時に流すと、向こうの作業場所とbuild/を取り合う（2026-12-10）。作業場所ごとに持ち主の印
# （.femu-remote-lock/owner、中身はMac側のホスト名とPID）を置き、使用中なら<名前>-2、-3…を使う。印は終わったら消す。
# 持ち主のPIDがMacで生きていなければ印を取り直す。
me="$(hostname -s):$$"
lock=.femu-remote-lock
remote_dir=""
i=1
while [ "$i" -le 8 ]; do
  cand="work/femu-offload/trees/$name"
  [ "$i" -gt 1 ] && cand="$cand-$i"
  # mkdirで原子的に取る。取れなければ持ち主を読み、Macで死んでいれば消して取り直す。
  if ssh -o BatchMode=yes "$host" "mkdir -p '$cand' && mkdir '$cand/$lock' 2>/dev/null && echo '$me' > '$cand/$lock/owner'"; then
    remote_dir=$cand
    break
  fi
  holder=$(ssh -o BatchMode=yes "$host" "cat '$cand/$lock/owner' 2>/dev/null" || true)
  if [ "${holder%%:*}" = "$(hostname -s)" ] && ! kill -0 "${holder##*:}" 2>/dev/null; then
    ssh -o BatchMode=yes "$host" "rm -rf '$cand/$lock'"
    continue
  fi
  i=$((i + 1))
done
if [ -z "$remote_dir" ]; then
  echo "run-mutation-remote: 同じworktreeの遠隔実行が8本使用中。Macで流すこと" >&2
  exit 75
fi
release_remote() {
  ssh -o BatchMode=yes "$host" "rm -rf '$remote_dir/$lock'" 2>/dev/null || true
}
# 手元の実行を止めても、sshを切るだけでは向こうの実行は止まらない（2026-12-10）。向こうのtimeoutのPID（プロセス
# グループの長。GNU timeoutは自分をグループの長にし、子孫は同じグループに入る）にTERMを送ってから印を消す。
stop_remote() {
  ssh -o BatchMode=yes "$host" "p=\$(cat '$remote_dir/$lock/pid' 2>/dev/null) && [ -n \"\$p\" ] && kill -TERM -- -\$p" 2>/dev/null || true
  [ -n "${ssh_pid:-}" ] && kill "$ssh_pid" 2>/dev/null || true
}
trap release_remote EXIT
trap 'stop_remote; release_remote; trap - EXIT; exit 130' INT
trap 'stop_remote; release_remote; trap - EXIT; exit 143' TERM
# 作業ツリーをそのまま送る（未コミットの変更も含む）。.gitignoreの対象、build/、docs.local/、.gitは送らない。
# 向こうのbuild/は残すので、2回目からは差分ビルドになる。更新時刻は写さず、中身が変わったファイルだけを送る
# （--checksum）。Macの更新時刻を写すと、前回の遠隔ビルドより前に手元で直したファイルがビルドより古く見え、
# makeが組み直さずに古いバイナリで判定していた（2026-12-10、RTDB-12）。送ったファイルは向こうの今の時刻になる。
rsync -rlpD --checksum --delete --exclude=/build/ --exclude=/docs.local/ --exclude=/.git --exclude=/mut-out.json --exclude=/.femu-remote-lock \
  --filter=':- .gitignore' ./ "$host:$remote_dir/"

secs=$(( left * 60 ))
started=$(date +%s)
echo "run-mutation-remote: ${host}:${remote_dir} で実行する（上限${left}分、メモリ${mem}）" >&2
rc=0
# 前面のsshを待つ間はTERMの処理が遅れるので、裏で走らせてwaitで待つ（waitはシグナルで抜ける）。
ssh -n -o BatchMode=yes "$host" "cd '$remote_dir' && export PATH=\$HOME/work/femu-offload/tmtc-src/build:\$PATH TMT_REAL_CC=/usr/bin/clang FEMU_MUT_SLOT_DIR=\$HOME/work/femu-offload/slots FEMU_MUT_SLOTS=$slots FEMU_MUT_MAX_LOAD=48 FEMU_MUT_NO_SANITIZER=${FEMU_MUT_NO_SANITIZER:-0} && rm -f mut-out.json && echo \$\$ > '$lock/pid' && FEMU_MUT_MEMORY_MAX=$mem exec timeout --signal=TERM --kill-after=60 $secs sh scripts/run-mutation.sh -j 16 $args" &
ssh_pid=$!
wait "$ssh_pid" || rc=$?
if [ -n "$out" ]; then
  if scp -q "$host:$remote_dir/mut-out.json" "$out" 2>/dev/null; then
    echo "run-mutation-remote: 結果を $out に持ち帰った" >&2
  else
    echo "run-mutation-remote: 結果のファイルが無い（rc=$rc）" >&2
  fi
fi
# tmtcは途中で止められても、そこまでの結果を書く。完了していない結果を、完了したものとして扱わせない。
if [ -n "$out" ] && [ -f "$out" ] && ! python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1])).get("evaluation") != "complete")' "$out" 2>/dev/null; then
  echo "run-mutation-remote: 結果は完了していない（evaluationがcompleteではない）。残りを流し直すこと" >&2
  if ssh -n -o BatchMode=yes "$host" "journalctl --user --since '@${started}' --no-pager 2>/dev/null | grep -q 'scope: Failed with result .oom-kill'" 2>/dev/null; then
    echo "run-mutation-remote: 実行中にメモリ上限（${mem}）で止められたscopeがある" >&2
  fi
  [ "$rc" = 0 ] && rc=1
fi
[ "$rc" = 124 ] && echo "run-mutation-remote: ${until_h}時を過ぎたので止めた。残りはMacで流すこと" >&2
exit "$rc"
