#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

z3_bin=${Z3_EXE:-$(command -v z3 2>/dev/null || echo /opt/homebrew/bin/z3)}
if [ ! -x "$z3_bin" ]; then
  echo "z3 binary not found" >&2
  exit 1
fi

femu_verify_init smt build/smt-cache "$@"
Z3_VER=$("$z3_bin" --version 2>/dev/null | head -n 1)

check_smt() {
  file=$1
  expected=$2
  out=$("$z3_bin" "$file")
  unsat_count=$(printf '%s\n' "$out" | grep -c '^unsat$' || true)
  other_count=$(printf '%s\n' "$out" | grep -v '^unsat$' | grep -c '.' || true)
  if [ "$unsat_count" -ne "$expected" ] || [ "$other_count" -ne 0 ]; then
    echo "[smt] FAILED on $file: got unsat=$unsat_count other=$other_count" >&2
    printf '%s\n' "$out" >&2
    return 1
  fi
  echo "smt-summary: $unsat_count/$expected unsat"
}

schedule_smt() {
  file=$1
  expected=$2
  digest=$({ printf 'z3=%s\nexpected=%s\n' "$Z3_VER" "$expected"; cat "$file"; } | femu_sha256_stdin)
  femu_schedule "$(basename "$file" .smt2)" "$digest" check_smt "$file" "$expected"
}

FEMU_SUMMARY_RE='^smt-summary:'
# 重い順に並べる（先に投入したジョブほど早く走り始める）。
schedule_smt "verification/smt/verify_number_order_equiv.smt2" 6
schedule_smt "verification/smt/verify_simd_equiv.smt2" 5
schedule_smt "verification/smt/verify_crypto_equiv.smt2" 4
schedule_smt "verification/smt/verify_clock_wire_equiv.smt2" 4
schedule_smt "verification/smt/verify_re2_cel_equiv.smt2" 5
schedule_smt "verification/smt/verify_tx_agg_equiv.smt2" 4
schedule_smt "verification/smt/verify_storage_auth_equiv.smt2" 5
schedule_smt "verification/smt/verify_functions_equiv.smt2" 5

femu_finish "All Z3 SMT equivalence proofs unsat"
