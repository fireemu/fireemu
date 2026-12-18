#!/bin/sh
# scripts/verify-pal.sh を Ubuntu機（ssh名 ubuntu、32コア）で流す。作業ツリーを ~/work/lanes/<名前>/ へ同期し
# （build/ は向こうに残して証明の印を使い回す）、scripts/run-verify-ubuntu.sh で上限つきの一時サービスとして実行する。
# Ubuntu機を使ってよいのは、利用者の連絡を記録した日（/private/tmp/femu-ubuntu-ok）の20時まで。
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
if [ "$(cat /private/tmp/femu-ubuntu-ok 2>/dev/null)" != "$(date -Idate)" ]; then
  echo "verify-pal-remote: Ubuntu機の使用連絡が今日の分として記録されていない。Macで流すこと" >&2; exit 2
fi
hour=$(expr "$(date +%H)" + 0)
minute=$(expr "$(date +%M)" + 0)
if [ "$hour" -ge 20 ]; then
  echo "verify-pal-remote: 20時を過ぎたのでUbuntu機は使わない" >&2; exit 2
fi
# 新しいレーンには、Ubuntu側で検証済みの印を種として写す（印は入力の内容で決まるので、変わったカーネルだけが流れる）。
ssh -o BatchMode=yes "$host" "mkdir -p work/lanes/$name/build/pal-proof && \
  find work/fireemu-fstar-pal/build/pal-proof -maxdepth 1 -name '*.ok' -exec cp --update=none {} work/lanes/$name/build/pal-proof/ \\;"
rsync -a --delete --exclude /build/ --exclude /docs.local/ --exclude /.git --exclude /.worktree/ ./ "$host:work/lanes/$name/"
# 終わり（20時）までに収まるよう、残り時間を上限にする。
minutes=$(( (20 - hour) * 60 - minute - 5 ))
ssh -o BatchMode=yes "$host" "cd work/lanes/$name && FEMU_UNIT=femu-pal-$name FEMU_TIMEOUT_MIN=$minutes \
  FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-12} FEMU_MEM_MAX=${FEMU_MEM_MAX:-24G} ./scripts/run-verify-ubuntu.sh scripts/verify-pal.sh $*"
