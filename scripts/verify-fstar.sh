#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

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

femu_verify_init fstar build/fstar-proof "$@"
update=0
for arg in $FEMU_REST_ARGS; do
  case "$arg" in
    --update) update=1 ;;
    *)
      echo "Unknown option: $arg (supported: --update, --no-cache)" >&2
      exit 1
      ;;
  esac
done

# Under --no-cache, ignore existing .checked files and reverify from an empty directory.
CHECKED_DIR=$FEMU_CACHE_DIR
if [ "$FEMU_NO_CACHE" = "1" ]; then
  CHECKED_DIR="$FEMU_SCRATCH/checked"
  mkdir -p "$CHECKED_DIR"
fi

FSTAR_FLAGS="--report_assumes error --z3rlimit 30 --warn_error -288"
KRML_FLAGS="-minimal -drop Prims -ftail-calls"
TOOL_ID=$({ "$fstar" --version 2>/dev/null || true; "$krml" -version 2>/dev/null || true; cat "$krml"; } | femu_sha256_stdin)

# Verify one module and (if extraction entries are given) run unmodified KaRaMeL extraction and zero-diff check.
# F* modules are independent and can run in parallel.
run_module() {
  module=$1
  dest=$2
  shift 2
  src_fst="proof/fstar/$module.fst"

  # shellcheck disable=SC2086
  "$fstar" $FSTAR_FLAGS --include proof/fstar --cache_checked_modules --cache_dir "$CHECKED_DIR" "$src_fst"

  if [ "$#" -eq 0 ]; then
    echo "fstar-summary: verified (no extraction)"
    return 0
  fi

  extract_dir="$FEMU_SCRATCH/$module"
  mkdir -p "$extract_dir/stable"
  entry_args=""
  for fn in "$@"; do
    entry_args="$entry_args --custard_entry ${module}.${fn}"
  done

  # shellcheck disable=SC2086
  "$fstar" --include proof/fstar --cache_dir "$CHECKED_DIR" --codegen KrmlC \
    $entry_args -o "$extract_dir/${module}.krml" "$src_fst"

  # shellcheck disable=SC2086
  "$krml" $KRML_FLAGS -add-early-include '"femu_krml_runtime.h"' \
    -bundle "Custard=*[rename=${module},rename-prefix]" \
    -skip-compilation -tmpdir "$extract_dir" "$extract_dir/${module}.krml"

  if grep -q 'init_globals' "$extract_dir/${module}.h"; then
    echo "ERROR: Extracted ${module}.h must not require mutable global initialization" >&2
    return 1
  fi

  for file in "${module}.c" "${module}.h"; do
    sed 's/[[:blank:]]*$//; /KaRaMeL invocation:/d; ${/^$/d;}' "$extract_dir/$file" > "$extract_dir/stable/$file"
  done

  if [ "$update" = "1" ]; then
    mkdir -p "$dest"
    cp "$extract_dir/stable/${module}.c" "$extract_dir/stable/${module}.h" "$dest/"
    echo "fstar-summary: verified, updated $dest/${module}.{c,h}"
  else
    diff -u "$dest/${module}.c" "$extract_dir/stable/${module}.c"
    diff -u "$dest/${module}.h" "$extract_dir/stable/${module}.h"
    echo "fstar-summary: verified, extraction diff OK ($# entries)"
  fi
}

# module <name> [<dest> <entry...>]
module() {
  name=$1
  dest=${2:--}
  if [ "$#" -ge 2 ]; then shift 2; else shift 1; fi
  if [ "$update" = "1" ]; then
    digest="-"
  else
    # Cache key: tools, flags, entry list, proof source, and committed extraction.
    digest=$(
      {
        printf 'tool=%s\nfstar=%s\nkrml=%s\ndest=%s\nentries=%s\n' "$TOOL_ID" "$FSTAR_FLAGS" "$KRML_FLAGS" "$dest" "$*"
        cat "proof/fstar/$name.fst"
        if [ "$dest" != "-" ]; then
          cat "$dest/$name.c" "$dest/$name.h" 2>/dev/null || echo "missing-extraction"
        fi
      } | femu_sha256_stdin
    )
  fi
  femu_schedule "$name" "$digest" run_module "$name" "$dest" "$@"
}

FEMU_SUMMARY_RE='^fstar-summary:'
# femu-registry-begin: Between here and femu-registry-end is only verification registration. Each entry's cache key includes its own args and inputs, so this block is excluded from the script ID (adding one entry preserves other stamps).

module FemuOrderSpec
module FemuBTreeSpec
module FemuRtdbOptionalConcat
module FemuRtdbFinite
module FemuRtdbRuns
module FemuRtdbTail
module FemuClockSpec
module FemuPbWire native/codec/generated \
  pb_read_varint64 pb_read_tag pb_read_len_delim pb_skip_payload
module FemuJsonEscape native/json/generated \
  json_decode_escape
module FemuCrypto native/crypto/generated \
  ct_memeq b64url_encode_sextet b64url_decode_byte b64std_encode_sextet b64std_decode_byte
module FemuWireSpec native/wire/generated \
  grpc_msg_needs_pct_encode h2_read_frame_header grpc_read_frame_header hpack_decode_prefix_u32
module FemuWsSpec native/wire/generated \
  ws_read_frame_header ws_close_code_sendable
module FemuRe2Spec native/re2/generated \
  re2_is_word_byte re2_is_word_boundary re2_ascii_lower re2_sparse_add
module FemuCelSpec native/cel/generated \
  cel_not4 cel_or4 cel_and4 cel_rule_covers_method cel_valid_utf16_slice
module FemuTxAggSpec native/services/generated \
  tx_i64_saturating_add tx_i64_checked_add tx_extremum_take_operand tx_write_seq_valid tx_is_expired
module FemuStorageAuthSpec native/services/generated \
  st_check_precond st_resumable_chunk_step st_gcs_range_step st_clamp_page_max auth_oob_transition
module FemuFunctionsSpec native/functions/generated \
  fn_event_is_terminal fn_event_step fn_retry_step_ms fn_https_error_http_status fn_frame_prefix_step fn_is_quiescent

# femu-registry-end
if [ "$update" = "1" ]; then
  femu_finish "All F* modules verified and KaRaMeL extractions regenerated"
else
  femu_finish "All F* modules verified and KaRaMeL extractions match the committed C"
fi
