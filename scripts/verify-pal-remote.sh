#!/bin/sh
# scripts/verify-pal.sh を Ubuntu機（ssh名 ubuntu、32コア）で流す。作業ツリーを ~/work/lanes/<名前>/ へ同期し
# （build/ は向こうに残して証明の印を使い回す）、scripts/run-verify-ubuntu.sh で上限つきの一時サービスとして実行する。
# Ubuntu機を使ってよいのは、利用者の連絡を記録した日（/private/tmp/femu-ubuntu-ok）の、記録した終わりの時刻まで（既定は20時）。
#
# 使い方: sh scripts/verify-pal-remote.sh <レーン名> [verify-pal.shへの引数...]
#   FEMU_VERIFY_JOBS（既定12。Ubuntuは同時に2レーンまで）、FEMU_MEM_MAX（既定24G）
# 同じツールで Mac と同じ判定になることは 2026-12-18 に867カーネルで確かめた（生成物は2618中10ファイルが
# uint64_t の型名の違いで式の形だけ異なり、どれも両方で証明が通る）。
set -eu
cd "$(dirname "$0")/.."
host=${FEMU_REMOTE_HOST:-ubuntu}
name=${1:?lane name}
shift
case "$name" in *[!A-Za-z0-9._-]*) echo "verify-pal-remote: bad lane name" >&2; exit 2 ;; esac
# 使用連絡の記録は「日付 終わりの時刻」（例: 2026-12-18 24）。時刻を省くと20時まで。
ok_line=$(cat /private/tmp/femu-ubuntu-ok 2>/dev/null || true)
ok_date=${ok_line%% *}
end_hour=20
case "$ok_line" in *" "*) end_hour=${ok_line#* } ;; esac
case "$end_hour" in ''|*[!0-9]*) echo "verify-pal-remote: 使用連絡の終わりの時刻が読めない: $end_hour" >&2; exit 2 ;; esac
if [ "$end_hour" -gt 24 ]; then end_hour=24; fi
if [ "$ok_date" != "$(date -Idate)" ]; then
  echo "verify-pal-remote: Ubuntu機の使用連絡が今日の分として記録されていない。Macで流すこと" >&2; exit 2
fi
hour=$(date +%H | sed "s/^0//")  # "08" is not octal; expr would exit 1 on 0 under set -e
minute=$(date +%M | sed "s/^0//")
if [ "$hour" -ge "$end_hour" ]; then
  echo "verify-pal-remote: ${end_hour}時を過ぎたのでUbuntu機は使わない" >&2; exit 2
fi
# 新しいレーンには、Ubuntu側で検証済みの印を種として写す（印は入力の内容で決まるので、変わったカーネルだけが流れる）。
ssh -o BatchMode=yes "$host" "mkdir -p work/lanes/$name/build/pal-proof && \
  find work/fireemu-fstar-pal/build/pal-proof -maxdepth 1 -name '*.ok' -exec cp --update=none {} work/lanes/$name/build/pal-proof/ \\;"
rsync -a --delete --exclude /build/ --exclude /docs.local/ --exclude /.git --exclude /.worktree/ --exclude target/ --exclude node_modules/ --exclude /tools/diff-oracle/ --exclude /tools/conformance-oracle-go/ --bwlimit=20000 ./ "$host:work/lanes/$name/"
# Ubuntu機で同時に流すのは2本まで（12ジョブずつで32コアに収め、メモリの上限の合計を48GiBに抑える）。
# 枠は ~/work/lanes/.slot-<n> のディレクトリで、持ち主（Macのホスト名とPID）を書く。持ち主が終わっていれば取り直す。
me="$(hostname -s):$$"
slot=""
waited=0
while [ -z "$slot" ]; do
  for n in 1 2; do
    lock="work/lanes/.slot-$n"
    if ssh -o BatchMode=yes "$host" "mkdir $lock 2>/dev/null && echo '$me' > $lock/owner"; then
      slot=$lock
      break
    fi
    holder=$(ssh -o BatchMode=yes "$host" "cat $lock/owner 2>/dev/null" || true)
    if [ "${holder%%:*}" = "$(hostname -s)" ] && ! kill -0 "${holder##*:}" 2>/dev/null; then
      ssh -o BatchMode=yes "$host" "rm -rf $lock"
    fi
  done
  if [ -z "$slot" ]; then
    if [ "$waited" -ge 3600 ]; then
      echo "verify-pal-remote: Ubuntu機の枠が1時間空かない。Macで流すこと" >&2; exit 3
    fi
    sleep 30
    waited=$((waited + 30))
  fi
done
trap 'ssh -o BatchMode=yes "$host" "rm -rf $slot"' EXIT INT TERM
hour=$(date +%H | sed "s/^0//")  # "08" is not octal; expr would exit 1 on 0 under set -e
minute=$(date +%M | sed "s/^0//")
if [ "$hour" -ge "$end_hour" ]; then
  echo "verify-pal-remote: 枠を待つ間に${end_hour}時を過ぎた" >&2; exit 2
fi
# 終わり（end_hour）までに収まるよう、残り時間を上限にする。
minutes=$(( (end_hour - hour) * 60 - minute - 5 ))
ssh -o BatchMode=yes "$host" "cd work/lanes/$name && FEMU_UNIT=femu-pal-$name FEMU_TIMEOUT_MIN=$minutes \
  FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-12} FEMU_MEM_MAX=${FEMU_MEM_MAX:-24G} ./scripts/run-verify-ubuntu.sh scripts/verify-pal.sh $*"
