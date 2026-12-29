#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

# FEMU_REQUIRE_PEQUIV=1 refuses to run without the PulseEquiv proofs. Decide that before any proof starts, and refuse a
# value other than 0 and 1: `true` would otherwise ask for the proofs and silently run without them.
case "${FEMU_REQUIRE_PEQUIV:-0}" in
  0|1) ;;
  *) echo "verify-smt: FEMU_REQUIRE_PEQUIV must be 0 or 1, not '$FEMU_REQUIRE_PEQUIV'" >&2; exit 2 ;;
esac
pequiv_root=${FEMU_PEQUIV_ROOT:-${PULSE_EQUIV_ROOT:-$HOME/work/pulse-equiv}}
pequiv_missing=""
if [ "${FEMU_NO_PEQUIV:-0}" = "1" ]; then
  pequiv_missing="FEMU_NO_PEQUIV=1 turns it off"
elif [ ! -f "$pequiv_root/tools/pequiv-suite.py" ] || [ ! -x "$pequiv_root/build/pair-checker" ]; then
  pequiv_missing="$pequiv_root has no build of it"
elif [ ! -f verification/pequiv.json ]; then
  pequiv_missing="verification/pequiv.json is missing"
fi
if [ "${FEMU_REQUIRE_PEQUIV:-0}" = "1" ] && [ -n "$pequiv_missing" ]; then
  echo "verify-smt: PulseEquiv is required here, but $pequiv_missing" >&2
  exit 1
fi

z3_bin=${Z3_EXE:-$(command -v z3 2>/dev/null || echo /opt/homebrew/bin/z3)}
if [ ! -x "$z3_bin" ]; then
  echo "z3 binary not found" >&2
  exit 1
fi

femu_verify_init smt build/smt-cache "$@"
# Identify the private executable that actually runs the proofs. Launchers may
# depend on their original location or on other commands, so run them uncached.
Z3_BINARY_SHA=""
mkdir "$FEMU_SCRATCH/tool"
z3_snapshot="$FEMU_SCRATCH/tool/${z3_bin##*/}"
if cp "$z3_bin" "$z3_snapshot" && chmod 500 "$z3_snapshot"; then
  case $(od -An -tx1 -N4 "$z3_snapshot" | tr -d '[:space:]') in
    7f454c46|feedface|cefaedfe|feedfacf|cffaedfe|cafebabe|bebafeca|cafebabf|bfbafeca)
      if Z3_VER=$("$z3_snapshot" --version); then
        z3_bin=$z3_snapshot
        Z3_BINARY_SHA=$(femu_sha256_stdin <"$z3_bin")
        Z3_PLATFORM=$(uname -srm)
      fi
      ;;
  esac
fi
if [ -z "$Z3_BINARY_SHA" ]; then
  echo '[smt] Running Z3 without cache because its native executable could not be pinned' >&2
fi

SMT_SEED_DIR=""
if [ "$FEMU_NO_CACHE" = "0" ] && [ -n "${FEMU_SMT_SEED_FROM:-}" ]; then
  seed_build="${FEMU_SMT_SEED_FROM%/}/build"
  if [ ! -L "$seed_build" ] && [ ! -L "$seed_build/smt-cache" ] && [ -d "$seed_build/smt-cache" ]; then
    SMT_SEED_DIR="$seed_build/smt-cache"
  fi
fi

# The seed directory is a trusted local input. A seed must match the receiving proof's
# exact key and report. Materialize the checked report locally without replacing a marker.
seed_smt() (
  label=$1
  proof_digest=$2
  expected=$3
  if [ -z "$SMT_SEED_DIR" ]; then return; fi
  key=$(printf '%s\n%s\n' "$proof_digest" "$FEMU_SCRIPT_ID" | femu_sha256_stdin)
  name="$label@$key.ok"
  source="$SMT_SEED_DIR/$name"
  target="$FEMU_CACHE_DIR/$name"
  if [ ! -f "$source" ] || [ -L "$source" ] || [ -e "$target" ] || [ -L "$target" ]; then return; fi

  report="$FEMU_SCRATCH/seed-$label"
  printf 'smt-summary: %s/%s unsat\n' "$expected" "$expected" >"$report"
  if cmp -s "$report" "$source"; then
    ln "$report" "$target" 2>/dev/null || true
  fi
)

check_smt() {
  file=$1
  expected=$2
  out=$("$z3_bin" "$3")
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
  label=$(basename "$file" .smt2)
  snapshot="$FEMU_SCRATCH/$label.smt2"
  cp "$file" "$snapshot"
  digest=-
  if [ -n "$Z3_BINARY_SHA" ]; then
    digest=$({
      printf 'z3=%s\nbinary=%s\nplatform=%s\nexpected=%s\n' "$Z3_VER" "$Z3_BINARY_SHA" "$Z3_PLATFORM" "$expected"
      cat "$snapshot"
    } | femu_sha256_stdin)
    seed_smt "$label" "$digest" "$expected"
  fi
  femu_schedule "$label" "$digest" check_smt "$file" "$expected" "$snapshot"
}

FEMU_SUMMARY_RE='^smt-summary:'
# Use PulseEquiv (direct LLVM IR equivalence + F*-verified LRAT proofs) for SIMD scan kernels when installed
# (12 checked proofs in ~4s cold / <0.3s cached vs ~55s for hand-written Z3 `verify_simd_equiv.smt2`).
if [ -z "$pequiv_missing" ]; then
  echo "[smt] Running PulseEquiv SIMD suite (verification/pequiv.json) ..."
  python3 "$pequiv_root/tools/pequiv-suite.py" verification/pequiv.json \
    --cache-dir build/pequiv-cache --report build/pequiv-report.json --markdown build/pequiv-summary.md
else
  # These proofs are older and cover the original femu_simd_first_* scans only.
  echo "[smt] No PulseEquiv ($pequiv_missing): femu_simd_any_* and femu_simd_first_cr_or_lf16 are not proved in this run" >&2
  schedule_smt "verification/smt/verify_simd_equiv.smt2" 4
fi
schedule_smt "verification/smt/verify_arena_align_equiv.smt2" 1
# Order heaviest first so long jobs start earliest.
schedule_smt "verification/smt/verify_number_order_equiv.smt2" 6
schedule_smt "verification/smt/verify_fs_exact_sum.smt2" 3
schedule_smt "verification/smt/verify_crypto_equiv.smt2" 8
schedule_smt "verification/smt/verify_clock_wire_equiv.smt2" 4
schedule_smt "verification/smt/verify_re2_cel_equiv.smt2" 5
schedule_smt "verification/smt/verify_tx_agg_equiv.smt2" 4
schedule_smt "verification/smt/verify_storage_auth_equiv.smt2" 5
schedule_smt "verification/smt/verify_fs_grpc_stream_wire.smt2" 4
schedule_smt "verification/smt/verify_functions_equiv.smt2" 7

femu_finish "All Z3 SMT equivalence proofs unsat"
