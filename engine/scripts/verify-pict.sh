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

mode=${1:-}
case "$mode" in
  ""|--update|--no-cache|--receipt-check) ;;
  *) echo "Unknown option: $mode (supported: --update, --no-cache)" >&2; exit 1 ;;
esac

if [ -z "$mode" ] && [ "${FEMU_PICT_CACHE:-0}" = 1 ] && command -v python3 >/dev/null 2>&1; then
  exec python3 scripts/pict-cache.py "$pict_bin" "$pict_check" verification/pict/*.pict
fi

check_model() {
  model=$1
  gen=$2
  base=${model%.pict}
  name=${base##*/}
  seed="${base}.seed.tsv"
  out="${base}.tsv"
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
  if ! awk 'NR > 1 && NF { found=1; exit } END { exit !found }' "$gen"; then
    echo "[pict] $name generated no data rows" >&2
    exit 1
  fi
  if [ "$mode" = "--update" ]; then
    cp "$gen" "$out"
  else
    diff -u "$out" "$gen"
  fi
  echo "[pict] $name ... OK"
}

if [ "$mode" = "--receipt-check" ]; then
  check_model "$2" "$3"
  exit
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for model in verification/pict/*.pict; do
  base=${model%.pict}
  check_model "$model" "$tmp/${base##*/}.tsv"
done
