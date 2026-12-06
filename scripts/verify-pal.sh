#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

pal=${PAL_EXE:-$(command -v pal 2>/dev/null || echo "$HOME/.local/share/toolchains/pal/target/release/pal")}
pal_root=${PAL_ROOT:-"$HOME/.local/share/toolchains/pal"}
fstar=${FSTAR_EXE:-$(command -v fstar.exe 2>/dev/null || echo "$HOME/.local/bin/fstar.exe")}

if [ ! -x "$pal" ]; then
  echo "pal binary not found" >&2
  exit 1
fi
if [ ! -d "$pal_root/pulse" ]; then
  echo "PAL pulse library directory not found at $pal_root/pulse" >&2
  exit 1
fi

cache=build/pal-proof
mkdir -p "$cache"
scratch=$(mktemp -d "$cache/run.XXXXXX")
trap 'rm -rf "$scratch"' EXIT

verify_kernel() {
  label=$1
  src=$2
  shift 2
  out="$scratch/$label"
  mkdir -p "$out"
  echo "[pal] $label ($*) ..."
  only_args=""
  for fn in "$@"; do
    only_args="$only_args --only-function $fn"
  done
  # shellcheck disable=SC2086
  "$pal" -q --portable -Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated \
    -DC2PULSE -DFEMU_SCALAR_SCANS $only_args "$src" -o "$out"
  for fn in "$@"; do
    verified=0
    for fst in "$out/Func_${fn}.fst" "$out/FuncImpl_${fn}.fst"; do
      if [ -f "$fst" ]; then
        "$fstar" --report_assumes error --z3rlimit 40 --warn_error -241-247-271-288 \
          --include "$pal_root/pulse" --include "$out" \
          --cache_checked_modules --cache_dir "$cache" "$fst"
        verified=1
      fi
    done
    if [ "$verified" -eq 0 ]; then
      echo "[pal] ERROR: no generated .fst found for function '$fn' in $out" >&2
      /bin/ls -la "$out" >&2
      exit 1
    fi
  done
  echo "[pal] $label ... OK"
}

# 1. femu_arena.h + femu_arena.c: alignment, chunk growth, checkpoint predicates, bounded zeroing
verify_kernel "femu_arena" "native/base/femu_arena.c" \
  femu_align_up_u64 femu_arena_next_chunk_cap femu_ckpt_keep_on_rollback femu_ckpt_keep_on_rebaseline femu_arena_zero_range

# 2. femu_slice.h + femu_utf8.c: RFC 3629 UTF-8 step, unbounded UTF-8 validator, UTF-16 unit counter, dunder check
verify_kernel "femu_utf8" "native/base/femu_utf8.c" \
  femu_utf8_step femu_utf8_validate femu_utf8_utf16_units femu_is_dunder_reserved

if [ -f "native/codec/femu_order_key.c" ]; then
  verify_kernel "femu_order_key" "native/codec/femu_order_key.c" \
    femu_f64_order_bits femu_write_be64 femu_write_be16 femu_escaped_bytes_bound femu_checked_add_u64 femu_checked_vector_key_bytes
fi

echo "All C-with-PAL kernels verified (unbounded separation-logic & arithmetic proofs, zero assumes)."
