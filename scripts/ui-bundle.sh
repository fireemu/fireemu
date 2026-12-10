#!/bin/sh
# 参照実装のEmulator UI（ui/、solid-js）をビルドし直し、native/ui/generated/femu_ui_bundle.cを作り直す。
# 使い方: sh scripts/ui-bundle.sh [参照実装のリポジトリ]（既定は~/work/firebase-emulator）
# 参照のui/node_modulesが要る（無ければ参照側で`pnpm -C ui install`）。ビルド出力は一時ディレクトリに置き、参照のui/distは触らない。
# 参照の`pnpm build`は`tsc --noEmit`の後に`vite build`を流す。ここでも同じ順に流す。
set -eu
cd "$(dirname "$0")/.."
ref=${1:-"$HOME/work/firebase-emulator"}
head_ref=$(sed 's/^ref: //' "$ref/.git/HEAD")
if [ -f "$ref/.git/$head_ref" ]; then
  commit=$(cat "$ref/.git/$head_ref")
elif [ -f "$ref/.git/packed-refs" ] && grep -q " $head_ref\$" "$ref/.git/packed-refs"; then
  commit=$(grep " $head_ref\$" "$ref/.git/packed-refs" | cut -d' ' -f1)
else
  commit=$head_ref
fi
case "$commit" in
  *[!0-9a-f]* | "") echo "ui-bundle: cannot read the reference commit ($commit)" >&2; exit 1 ;;
esac
[ "${#commit}" -eq 40 ] || { echo "ui-bundle: cannot read the reference commit ($commit)" >&2; exit 1; }
out=$(mktemp -d "${TMPDIR:-/tmp}/femu-ui-dist.XXXXXX")
trap 'rm -rf "$out"' EXIT
pnpm -C "$ref/ui" exec tsc --noEmit -p tsconfig.json
pnpm -C "$ref/ui" exec vite build --outDir "$out/dist" --emptyOutDir >/dev/null
python3 scripts/gen-ui-bundle.py "$out/dist" "$commit" > native/ui/generated/femu_ui_bundle.c.tmp
mv native/ui/generated/femu_ui_bundle.c.tmp native/ui/generated/femu_ui_bundle.c
echo "ui-bundle: $(grep -c '^/\* ' native/ui/generated/femu_ui_bundle.c) files from $commit"
