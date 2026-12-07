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
INC_FLAGS="-Inative/runtime -Inative/base -Inative/codec -Inative/codec/generated -Inative/store -Inative/json -Inative/json/generated -Inative/crypto -Inative/crypto/generated -Inative/io -Inative/wire -Inative/wire/generated -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated -Inative/services -Inative/services/generated"

echo "[cbmc] verify_arena.c (proof_arena_lifecycle) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 4 --function proof_arena_lifecycle verification/cbmc/verify_arena.c

echo "[cbmc] verify_utf8_path.c (proof_utf8_rfc3629_equiv) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --unwind 8 --function proof_utf8_rfc3629_equiv verification/cbmc/verify_utf8_path.c

echo "[cbmc] verify_utf8_path.c (proof_firestore_id_safety) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --unwind 8 --function proof_firestore_id_safety verification/cbmc/verify_utf8_path.c

echo "[cbmc] verify_order_key.c (proof_order_key_bounds) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --unwind 12 --function proof_order_key_bounds verification/cbmc/verify_order_key.c

echo "[cbmc] verify_cow_btree.c (proof_cow_btree_split_and_get) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 \
  --unwindset upsert_cow_rec:2,node_release.1:7,femu_btree_get.0:2,femu_btree_upsert.0:2 --unwind 4 \
  --function proof_cow_btree_split_and_get verification/cbmc/verify_cow_btree.c

echo "[cbmc] verify_cow_btree.c (proof_cow_btree_snapshot_isolation) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 \
  --unwindset upsert_cow_rec:1,remove_cow_rec:1,node_release.1:2,femu_btree_get.0:1,femu_btree_upsert.0:1 --unwind 6 \
  --function proof_cow_btree_snapshot_isolation verification/cbmc/verify_cow_btree.c

echo "[cbmc] verify_cow_btree.c (proof_cow_btree_remove_rebalance) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 \
  --unwindset upsert_cow_rec:2,remove_cow_rec:2,node_release.1:7,femu_btree_get.0:2,femu_btree_upsert.0:2 --unwind 4 \
  --function proof_cow_btree_remove_rebalance verification/cbmc/verify_cow_btree.c

echo "[cbmc] verify_json_crypto.c (proof_crypto_ct_and_b64url) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 5 \
  --function proof_crypto_ct_and_b64url verification/cbmc/verify_json_crypto.c

echo "[cbmc] verify_json_crypto.c (proof_json_escape_bounds) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 4 \
  --function proof_json_escape_bounds verification/cbmc/verify_json_crypto.c

echo "[cbmc] verify_clock_wire.c (proof_vclock_monotonic_and_timers) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 5 \
  --function proof_vclock_monotonic_and_timers verification/cbmc/verify_clock_wire.c

echo "[cbmc] verify_clock_wire.c (proof_h2_grpc_and_hpack_wire) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 7 \
  --function proof_h2_grpc_and_hpack_wire verification/cbmc/verify_clock_wire.c

echo "[cbmc] verify_clock_wire.c (proof_rest_path_and_pct_safety) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 6 \
  --function proof_rest_path_and_pct_safety verification/cbmc/verify_clock_wire.c

echo "[cbmc] verify_re2_cel.c (proof_re2_sparse_and_nfa) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 5 \
  --function proof_re2_sparse_and_nfa verification/cbmc/verify_re2_cel.c

echo "[cbmc] verify_re2_cel.c (proof_cel_kleene_and_budget) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 5 \
  --function proof_cel_kleene_and_budget verification/cbmc/verify_re2_cel.c

echo "[cbmc] verify_tx_agg.c (proof_tx_agg_and_pal_kernels) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 4 \
  --function proof_tx_agg_and_pal_kernels verification/cbmc/verify_tx_agg.c

echo "[cbmc] verify_storage_auth.c (proof_storage_auth_and_pal_kernels) ..."
# shellcheck disable=SC2086
"$cbmc_bin" $COMMON_FLAGS $INC_FLAGS --object-bits 12 --unwind 6 \
  --function proof_storage_auth_and_pal_kernels verification/cbmc/verify_storage_auth.c

echo "All CBMC proofs succeeded."
