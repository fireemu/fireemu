#!/bin/sh
# 差分テストに使う参照実装の実行ファイルが、参照チェックアウトのHEADより古くないことを確かめる。
# 古い実行ファイルと比べると、参照側で直った挙動との差分が「C版の不具合」に見える（2026-12-14、storage_793_list）。
# 使い方: sh scripts/check-reference-fresh.sh <参照チェックアウト> <fireemuの実行ファイル>
# 意図して古いものと比べるときは FEMU_REFERENCE_ALLOW_STALE=1 を付ける。
set -eu
repo=${1:?usage: check-reference-fresh.sh <reference checkout> <fireemu binary>}
bin=${2:?usage: check-reference-fresh.sh <reference checkout> <fireemu binary>}
test -x "$bin" || { echo "check-reference-fresh: $bin がない" >&2; exit 1; }
head_time=$(git -C "$repo" log -1 --format=%ct HEAD)
# GNU stat first: its -f is another option, which prints a file system report and fails.
bin_time=$(stat -c %Y "$bin" 2>/dev/null || stat -f %m "$bin")
if [ "$bin_time" -lt "$head_time" ]; then
  msg="check-reference-fresh: $bin は参照チェックアウトのHEAD（$(git -C "$repo" describe --tags --always)、$(git -C "$repo" log -1 --format=%cd --date=iso HEAD)）より古い。cargo build --bin fireemu で作り直す"
  if [ "${FEMU_REFERENCE_ALLOW_STALE:-0}" = 1 ]; then echo "$msg（FEMU_REFERENCE_ALLOW_STALE=1 なので続ける）" >&2; exit 0; fi
  echo "$msg" >&2
  exit 1
fi
