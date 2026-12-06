#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

fstar=${FSTAR_EXE:-$(command -v fstar.exe 2>/dev/null || echo "$HOME/.local/bin/fstar.exe")}
krml=${KARAMEL_EXE:-$(command -v krml 2>/dev/null || echo "$HOME/.local/bin/krml")}

if [ ! -x "$fstar" ]; then
  echo "fstar.exe not found" >&2
  exit 1
fi
if [ ! -x "$krml" ]; then
  echo "krml not found" >&2
  exit 1
fi

cache=build/fstar-proof
mkdir -p "$cache"
scratch=$(mktemp -d "$cache/extract.XXXXXX")
trap 'rm -rf "$scratch"' EXIT

for module in FemuOrderSpec FemuPbWire; do
  echo "[fstar] Verifying proof/fstar/$module.fst ..."
  "$fstar" --report_assumes error --z3rlimit 30 --warn_error -288 \
    --include proof/fstar --cache_checked_modules --cache_dir "$cache" \
    "proof/fstar/$module.fst"
done

update=${1:-}
dest="native/codec/generated"
extract_dir="$scratch/pbwire"
mkdir -p "$extract_dir"

echo "[krml] Extracting FemuPbWire -> $dest/FemuPbWire.{c,h} ..."
"$fstar" --include proof/fstar --cache_dir "$cache" --codegen KrmlC \
  --custard_entry FemuPbWire.pb_read_varint64 \
  --custard_entry FemuPbWire.pb_read_tag \
  --custard_entry FemuPbWire.pb_read_len_delim \
  --custard_entry FemuPbWire.pb_skip_payload \
  -o "$extract_dir/pbwire.krml" proof/fstar/FemuPbWire.fst

"$krml" -minimal -drop Prims -ftail-calls -add-early-include '"femu_krml_runtime.h"' \
  -bundle 'Custard=*[rename=FemuPbWire,rename-prefix]' \
  -skip-compilation -tmpdir "$extract_dir" "$extract_dir/pbwire.krml"

if grep -q 'init_globals' "$extract_dir/FemuPbWire.h"; then
  echo "ERROR: Extracted FemuPbWire.h must not require mutable global initialization" >&2
  exit 1
fi

mkdir -p "$extract_dir/stable"
for file in FemuPbWire.c FemuPbWire.h; do
  sed 's/[[:blank:]]*$//; /KaRaMeL invocation:/d; ${/^$/d;}' "$extract_dir/$file" > "$extract_dir/stable/$file"
done

if [ "$update" = "--update" ]; then
  mkdir -p "$dest"
  cp "$extract_dir/stable/FemuPbWire.c" "$extract_dir/stable/FemuPbWire.h" "$dest/"
  echo "[krml] Updated $dest/FemuPbWire.{c,h}"
else
  diff -u "$dest/FemuPbWire.c" "$extract_dir/stable/FemuPbWire.c"
  diff -u "$dest/FemuPbWire.h" "$extract_dir/stable/FemuPbWire.h"
  echo "[krml] Extraction diff verified OK"
fi
