#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

if [ -x /usr/bin/clang ]; then
  PATH="/usr/bin:$PATH"
  export PATH
fi

cbmc_bin=${CBMC_EXE:-$(command -v cbmc 2>/dev/null || echo /opt/homebrew/bin/cbmc)}
if [ ! -x "$cbmc_bin" ]; then
  echo "cbmc binary not found" >&2
  exit 1
fi

COMMON_FLAGS="--bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null"
INC_FLAGS="-Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated"

echo "[cbmc] verify_arena.c (proof_arena_lifecycle) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 4 --function proof_arena_lifecycle verification/cbmc/verify_arena.c

echo "[cbmc] verify_utf8_path.c (proof_utf8_rfc3629_equiv) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --unwind 8 --function proof_utf8_rfc3629_equiv verification/cbmc/verify_utf8_path.c

echo "[cbmc] verify_utf8_path.c (proof_firestore_id_safety) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --unwind 8 --function proof_firestore_id_safety verification/cbmc/verify_utf8_path.c

if [ -f "verification/cbmc/verify_order_key.c" ]; then
  echo "[cbmc] verify_order_key.c (proof_order_key_bounds) ..."
  # shellcheck disable=SC2086
  "$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --unwind 12 --function proof_order_key_bounds verification/cbmc/verify_order_key.c
fi

echo "All CBMC proofs succeeded."
