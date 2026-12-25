#!/bin/sh
# Rebuild the reference Emulator UI (ui/, solid-js) and regenerate native/ui/generated/femu_ui_bundle.c.
# Usage: sh scripts/ui-bundle.sh [reference repo] (default: parent repository if available)
# Requires reference ui/node_modules (run `pnpm -C ui install` there if missing). Build output goes to a temp dir so
# the reference ui/dist is untouched. Runs `tsc --noEmit` then `vite build`, matching the reference `pnpm build`.
set -eu
cd "$(dirname "$0")/.."
default_ref=$HOME/work/firebase-emulator
if [ -f ../ui/package.json ]; then default_ref=..; fi
ref=${1:-"$default_ref"}
commit=$(git -C "$ref" rev-parse HEAD)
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
