#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

pict_bin=${PICT_EXE:-$(command -v pict 2>/dev/null || echo /opt/homebrew/bin/pict)}
pict_check=${PICT_CHECK_EXE:-$(command -v pict-check 2>/dev/null || echo "$HOME/.local/bin/pict-check")}

if [ ! -x "$pict_bin" ]; then
  echo "pict binary not found" >&2
  exit 1
fi
if [ ! -x "$pict_check" ]; then
  echo "pict-check binary not found" >&2
  exit 1
fi

update=${1:-}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for model in verification/pict/*.pict; do
  base=${model%.pict}
  name=$(basename "$base")
  seed="${base}.seed.tsv"
  out="${base}.tsv"
  gen="$tmp/${name}.tsv"
  # A model can declare its required global generation order. PICT ignores the comment.
  order=$(sed -n 's/^# pict-order: //p' "$model")
  set --
  if [ -n "$order" ]; then
    set -- "/o:$order"
  fi
  echo "[pict] $name ..."
  if [ -f "$seed" ]; then
    "$pict_bin" "$model" "$@" "/e:$seed" > "$gen"
    "$pict_check" "$model" "$seed" "$gen"
  else
    "$pict_bin" "$model" "$@" > "$gen"
  fi
  if [ "$update" = "--update" ]; then
    cp "$gen" "$out"
  else
    diff -u "$out" "$gen"
  fi
  echo "[pict] $name ... OK"
done
