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

for module in FemuOrderSpec FemuPbWire FemuBTreeSpec FemuJsonEscape FemuCrypto FemuClockSpec FemuWireSpec FemuRe2Spec FemuCelSpec FemuTxAggSpec FemuStorageAuthSpec; do
  echo "[fstar] Verifying proof/fstar/$module.fst ..."
  "$fstar" --report_assumes error --z3rlimit 30 --warn_error -288 \
    --include proof/fstar --cache_checked_modules --cache_dir "$cache" \
    "proof/fstar/$module.fst"
done

update=${1:-}

extract_bundle() {
  bundle=$1
  src_fst=$2
  dest=$3
  shift 3

  extract_dir="$scratch/$bundle"
  mkdir -p "$extract_dir"
  echo "[krml] Extracting $bundle -> $dest/$bundle.{c,h} ..."
  entry_args=""
  for fn in "$@"; do
    entry_args="$entry_args --custard_entry ${bundle}.${fn}"
  done

  # shellcheck disable=SC2086
  "$fstar" --include proof/fstar --cache_dir "$cache" --codegen KrmlC \
    $entry_args -o "$extract_dir/${bundle}.krml" "$src_fst"

  "$krml" -minimal -drop Prims -ftail-calls -add-early-include '"femu_krml_runtime.h"' \
    -bundle "Custard=*[rename=${bundle},rename-prefix]" \
    -skip-compilation -tmpdir "$extract_dir" "$extract_dir/${bundle}.krml"

  if grep -q 'init_globals' "$extract_dir/${bundle}.h"; then
    echo "ERROR: Extracted ${bundle}.h must not require mutable global initialization" >&2
    exit 1
  fi

  mkdir -p "$extract_dir/stable"
  for file in "${bundle}.c" "${bundle}.h"; do
    sed 's/[[:blank:]]*$//; /KaRaMeL invocation:/d; ${/^$/d;}' "$extract_dir/$file" > "$extract_dir/stable/$file"
  done

  if [ "$update" = "--update" ]; then
    mkdir -p "$dest"
    cp "$extract_dir/stable/${bundle}.c" "$extract_dir/stable/${bundle}.h" "$dest/"
    echo "[krml] Updated $dest/${bundle}.{c,h}"
  else
    diff -u "$dest/${bundle}.c" "$extract_dir/stable/${bundle}.c"
    diff -u "$dest/${bundle}.h" "$extract_dir/stable/${bundle}.h"
    echo "[krml] $bundle extraction diff verified OK"
  fi
}

extract_bundle "FemuPbWire" "proof/fstar/FemuPbWire.fst" "native/codec/generated" \
  pb_read_varint64 pb_read_tag pb_read_len_delim pb_skip_payload

extract_bundle "FemuJsonEscape" "proof/fstar/FemuJsonEscape.fst" "native/json/generated" \
  json_decode_escape

extract_bundle "FemuCrypto" "proof/fstar/FemuCrypto.fst" "native/crypto/generated" \
  ct_memeq b64url_encode_sextet b64url_decode_byte b64std_encode_sextet b64std_decode_byte

extract_bundle "FemuWireSpec" "proof/fstar/FemuWireSpec.fst" "native/wire/generated" \
  grpc_msg_needs_pct_encode h2_read_frame_header grpc_read_frame_header hpack_decode_prefix_u32

extract_bundle "FemuRe2Spec" "proof/fstar/FemuRe2Spec.fst" "native/re2/generated" \
  re2_is_word_byte re2_is_word_boundary re2_ascii_lower re2_sparse_add

extract_bundle "FemuCelSpec" "proof/fstar/FemuCelSpec.fst" "native/cel/generated" \
  cel_not4 cel_or4 cel_and4 cel_rule_covers_method cel_valid_utf16_slice

extract_bundle "FemuTxAggSpec" "proof/fstar/FemuTxAggSpec.fst" "native/services/generated" \
  tx_i64_saturating_add tx_i64_checked_add tx_extremum_take_operand tx_write_seq_valid tx_is_expired

extract_bundle "FemuStorageAuthSpec" "proof/fstar/FemuStorageAuthSpec.fst" "native/services/generated" \
  st_check_precond st_resumable_chunk_step st_gcs_range_step st_clamp_page_max auth_oob_transition
