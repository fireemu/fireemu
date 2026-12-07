#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

z3_bin=${Z3_EXE:-$(command -v z3 2>/dev/null || echo /opt/homebrew/bin/z3)}
if [ ! -x "$z3_bin" ]; then
  echo "z3 binary not found" >&2
  exit 1
fi

check_smt() {
  file=$1
  expected=$2
  echo "[smt] $file (expecting $expected unsat) ..."
  out=$("$z3_bin" "$file")
  unsat_count=$(printf '%s\n' "$out" | grep -c '^unsat$' || true)
  other_count=$(printf '%s\n' "$out" | grep -v '^unsat$' | grep -c '.' || true)
  if [ "$unsat_count" -ne "$expected" ] || [ "$other_count" -ne 0 ]; then
    echo "[smt] FAILED on $file: got unsat=$unsat_count other=$other_count" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "[smt] $file ... OK ($unsat_count/$expected unsat)"
}

check_smt "verification/smt/verify_simd_equiv.smt2" 5
check_smt "verification/smt/verify_number_order_equiv.smt2" 6
check_smt "verification/smt/verify_crypto_equiv.smt2" 4
check_smt "verification/smt/verify_clock_wire_equiv.smt2" 4
check_smt "verification/smt/verify_re2_cel_equiv.smt2" 5
check_smt "verification/smt/verify_tx_agg_equiv.smt2" 4
check_smt "verification/smt/verify_storage_auth_equiv.smt2" 5
