#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

INC_FLAGS="-Inative/rtdb -Inative/runtime -Inative/base -Inative/os -Inative/codec -Inative/codec/generated -Inative/store -Inative/json -Inative/json/generated -Inative/crypto -Inative/crypto/generated -Inative/io -Inative/wire -Inative/wire/generated -Inative/re2 -Inative/re2/generated -Inative/cel -Inative/cel/generated -Inative/services -Inative/services/generated -Inative/functions -Inative/functions/generated"

check_cbmc_registry_parity() {
  python3 -B - <<'PY'
import os
import runpy
import re
import sys
import subprocess
from pathlib import Path

makefile = Path("Makefile").read_text(encoding="utf-8")
# Use the same shell registrations and Make recipes as execution, including loop
# expansion, per-proof flags and command-line Make overrides.
def inventory(command):
    return subprocess.check_output(command, text=True).splitlines()

source = Path("verification/cbmc/verify_http1_framing.c")
proofs = set(re.findall(r"^\s*void\s+(proof_\w+)\s*\(\s*(?:void)?\s*\)\s*\{", source.read_text(), re.M))
if not proofs:
    sys.exit("[cbmc-parity] no HTTP/1 proofs found")

entries = set()
harnesses = set()
aggregate = {}
for row in inventory(["sh", "scripts/verify-cbmc.sh", "--list-registry"]):
    src, fn, args = row.split("\t")
    if fn in harnesses:
        sys.exit(f"[cbmc-parity] duplicate harness: {fn}")
    entries.add((src, fn))
    harnesses.add(fn)
    if src == str(source):
        aggregate[fn] = args.split()

standalone = {}
for row in inventory(["make", "-s", "--no-print-directory", "list-http1-framing"]):
    fn, *args = row.split()
    if fn in standalone:
        sys.exit(f"[cbmc-parity] duplicate standalone proof: {fn}")
    standalone[fn] = args

errors = runpy.run_path("scripts/check-cbmc-sources.py")["registry_errors"](entries)
for fn in sorted(proofs | aggregate.keys() | standalone.keys()):
    if fn not in proofs or fn not in aggregate or aggregate[fn] != standalone.get(fn):
        errors.append(f"{fn}: in harness={fn in proofs}, aggregate={aggregate.get(fn)}, standalone={standalone.get(fn)}")

# 2. Every standalone Makefile cbmc --function <fn> must be registered in scripts/verify-cbmc.sh.
for m in re.finditer(r"--function\s+([A-Za-z_][A-Za-z0-9_]*)", makefile):
    fn = m.group(1)
    if fn not in harnesses:
        errors.append(f"Makefile standalone CBMC function missing from scripts/verify-cbmc.sh: {fn}")

# 3. Validate FEMU_CBMC_ONLY before running or touching cache state.
only = os.environ.get("FEMU_CBMC_ONLY", "")
if only:
    wants = [w for w in only.split(",") if w]
    if not wants:
        errors.append(f"FEMU_CBMC_ONLY={only!r} selected 0 harnesses")
    else:
        missing_only = [w for w in wants if w not in harnesses]
        if missing_only:
            errors.append(f"FEMU_CBMC_ONLY matched no registered harness for: {', '.join(missing_only)}")

if errors:
    for err in errors:
        print(f"[cbmc-parity] ERROR: {err}", file=sys.stderr)
    sys.exit(1)
PY
}

initialize_cbmc() {
check_cbmc_registry_parity
if [ "${1:-}" = "--check-registry" ]; then
  exit 0
fi

. scripts/verify-lib.sh

femu_verify_init cbmc build/cbmc-cache "$@"
cache_helper=scripts/cbmc-cache-seed.py
# Every proof started below inherits descriptor 9. A run directory counts as another active verifier until all the
# processes that hold it are gone.
exec 9>"$FEMU_SCRATCH/owner"
python3 "$cache_helper" hold 9 || echo "[cbmc] could not lock the run directory" >&2
cbmc_run=${FEMU_SCRATCH##*/}
CBMC_ATTEMPT=""
CBMC_STATE=1
if state=$(python3 "$cache_helper" begin "$cbmc_run"); then
  CBMC_ATTEMPT=${state%% *}
  CBMC_STATE=${state#* }
  case "$CBMC_STATE" in
    0) ;;
    2)
      echo "[cbmc] the previous attempt was interrupted; reusing what the last completed one recorded" >&2
      FEMU_TRUSTED_STAMPS="$FEMU_CACHE_DIR/seed-recorded" ;;
    *)
      echo "[cbmc] previous or concurrent attempt is incomplete; rerunning proofs" >&2
      FEMU_NO_CACHE=1 ;;
  esac
else
  # Without the helper, old evidence must be ineligible before uncached proofs are run.
  if [ ! -L build ] && [ ! -L "$FEMU_CACHE_DIR" ]; then
    rm -f "$FEMU_CACHE_DIR/seed-attempt"
  fi
  FEMU_NO_CACHE=1
fi

if [ -x /usr/bin/clang ]; then
  PATH="/usr/bin:$PATH"
  export PATH
fi

cbmc_bin=${CBMC_EXE:-$(command -v cbmc 2>/dev/null || echo /opt/homebrew/bin/cbmc)}
cc_pre=${CC_PRE:-$(command -v clang 2>/dev/null || command -v cc)}

# Targeted Model Checking (TMC: tmc on PATH, or $HOME/work/targeted-model-checking/tmc).
# FEMU_MODEL_CHECKER is auto (default: prefer TMC, fall back to CBMC on UNKNOWN/unsupported flags) / tmc / cbmc.
checker_pref=${FEMU_MODEL_CHECKER:-auto}
tmc_bin=""
find_tmc() {
  for cand in "${TMC_EXE:-}" "$(command -v tmc 2>/dev/null || true)" "$HOME/work/targeted-model-checking/tmc"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}
case "$checker_pref" in
  auto)
    tmc_bin=$(find_tmc) || tmc_bin=""
    ;;
  tmc)
    tmc_bin=$(find_tmc) || { echo "tmc binary not found (set TMC_EXE or build ~/work/targeted-model-checking)" >&2; exit 1; }
    ;;
  cbmc)
    tmc_bin=""
    ;;
  *)
    echo "Unsupported FEMU_MODEL_CHECKER=$checker_pref (expected auto|tmc|cbmc)" >&2
    exit 1
    ;;
esac
if [ -z "$tmc_bin" ] && [ ! -x "$cbmc_bin" ]; then
  echo "neither tmc nor cbmc binary found" >&2
  exit 1
fi
TMC_VER=""
if [ -n "$tmc_bin" ]; then
  TMC_VER=$("$tmc_bin" --version 2>/dev/null | head -n 1 || echo unknown)
fi


# External CDCL SAT solver. FEMU_CBMC_SOLVER is auto (default) / cadical / kissat / builtin.
# Under auto, only heavy=1 harnesses use the external solver; lighter ones use built-in MiniSAT
# (DIMACS transfer and process startup cost more on small CNFs).
solver_pref=${FEMU_CBMC_SOLVER:-auto}
ext_solver_bin=""
solver_id="builtin-minisat2"
find_solver() {
  for cand in "$(command -v "$1" 2>/dev/null || true)" "/opt/homebrew/bin/$1" "/usr/local/bin/$1" "/usr/bin/$1"; do
    if [ -n "$cand" ] && [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}
case "$solver_pref" in
  builtin) ;;
  cadical|kissat)
    ext_solver_bin=$(find_solver "$solver_pref") || { echo "$solver_pref not found" >&2; exit 1; }
    solver_id="$solver_pref:$("$ext_solver_bin" --version 2>/dev/null | head -n 1 || echo unknown)"
    ;;
  auto)
    if ext_solver_bin=$(find_solver cadical); then
      solver_id="auto-cadical:$("$ext_solver_bin" --version 2>/dev/null | head -n 1 || echo unknown)"
    elif ext_solver_bin=$(find_solver kissat); then
      solver_id="auto-kissat:$("$ext_solver_bin" --version 2>/dev/null | head -n 1 || echo unknown)"
    fi
    ;;
  *)
    echo "Unsupported FEMU_CBMC_SOLVER=$solver_pref (expected auto|cadical|kissat|builtin)" >&2
    exit 1
    ;;
esac

CBMC_VER=$("$cbmc_bin" --version 2>/dev/null | tr '\n' ' ')
cbmc_environment() {
  python3 "$cache_helper" fingerprint "$cbmc_bin" "$cc_pre" "$ext_solver_bin" "$tmc_bin"
}
if [ -z "$CBMC_ATTEMPT" ] || ! CBMC_ENV_ID=$(cbmc_environment); then
  echo "[cbmc] tool identity unavailable; running proofs without reusable success markers" >&2
  FEMU_NO_CACHE=1
  CBMC_ENV_ID=""
fi
if [ "${FEMU_CBMC_SEED_FROM:-}" ] && [ "$FEMU_NO_CACHE" = 0 ]; then
  python3 "$cache_helper" seed "$CBMC_ENV_ID" "$FEMU_CBMC_SEED_FROM" ||
    echo "[cbmc] seed unavailable; continuing with the local cache" >&2
fi
COMMON_FLAGS="--bounds-check --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions --malloc-may-fail --malloc-fail-null"

# Use the independent engine only when it can honor every requested check and loop bound.
prepare_tmc_args() {
  tmc_uw=8
  tmc_extra=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      # The independent engine checks these by default and models allocation failure.
      --bounds-check|--pointer-check|--signed-overflow-check|--div-by-zero-check|--unwinding-assertions|--malloc-may-fail|--malloc-fail-null) ;;
      --unsigned-overflow-check) tmc_extra="$tmc_extra $1" ;;
      --unwind|--object-bits)
        case "${2-}" in ''|*[!0-9]*) return 1 ;; esac
        if [ "$1" = "--unwind" ]; then
          tmc_uw=$2
        else
          tmc_extra="$tmc_extra $1 $2"
        fi
        shift ;;
      # These CBMC optimizations do not select properties or change bounds.
      --drop-unused-functions|--slice-formula) ;;
      *) return 1 ;;
    esac
    shift
  done
}

# Proofs that tmc did not decide within its limit. CBMC decided them after that wait anyway, so they go to it at once.
TMC_UNDECIDED=verification/cbmc/tmc-undecided.txt

run_cbmc() {
  solver_flags=$1
  src=$2
  fn=$3
  extra_cpp=$4
  cbmc_args=$5
  # Split both sets of flags exactly as in the CBMC invocation below.
  # shellcheck disable=SC2086
  if [ -n "$tmc_bin" ] && prepare_tmc_args $COMMON_FLAGS $cbmc_args &&
    { [ "$checker_pref" = "tmc" ] || ! grep -qxF "$fn" "$TMC_UNDECIDED"; }; then
    tmc_rc=0
    # shellcheck disable=SC2086
    "$tmc_bin" --engine independent --timeout-ms "${FEMU_TMC_TIMEOUT_MS:-30000}" --unwind "$tmc_uw" $tmc_extra $INC_FLAGS $extra_cpp "$src" "$fn" || tmc_rc=$?
    if [ "$tmc_rc" -eq 0 ]; then
      return 0
    fi
    if [ "$tmc_rc" -eq 10 ] || [ "$checker_pref" = "tmc" ]; then
      return "$tmc_rc"
    fi
    echo "[tmc] fallback to cbmc for $fn (exit=$tmc_rc)" >&2
    echo "$fn" >>"$FEMU_SCRATCH/tmc-undecided"
  fi
  if [ ! -x "$cbmc_bin" ]; then
    echo "cbmc binary not found for fallback on $fn" >&2
    return 1
  fi
  # shellcheck disable=SC2086
  "$cbmc_bin" $solver_flags $COMMON_FLAGS $INC_FLAGS $extra_cpp $cbmc_args --function "$fn" "$src"
}

FEMU_CBMC_MATCHED=","

# harness <src> <fn> <heavy 0|1> <extra -D flags> <CBMC args>
harness() {
  src=$1
  fn=$2
  heavy=$3
  extra_cpp=$4
  cbmc_args=$5

  if [ -n "${FEMU_CBMC_ONLY:-}" ]; then
    case ",$FEMU_CBMC_ONLY," in
      *",$fn,"*) FEMU_CBMC_MATCHED="${FEMU_CBMC_MATCHED}${fn}," ;;
      *) return 0 ;;
    esac
  fi

  solver_flags=""
  eff_solver="builtin-minisat2"
  case " $cbmc_args " in
    *" --z3 "*)
      # An SMT proof cannot also select an external SAT solver. Key this proof on the actual Z3 binary.
      z3_path=$(command -v z3) || { echo "z3 not found for $fn" >&2; exit 1; }
      z3_id=$(python3 "$cache_helper" fingerprint "$cbmc_bin" "$cc_pre" "$z3_path") || exit 1
      eff_solver="z3:$z3_id" ;;
    *)
      if [ -n "$ext_solver_bin" ] && { [ "$solver_pref" != "auto" ] || [ "$heavy" = "1" ]; }; then
        solver_flags="--external-sat-solver $ext_solver_bin"
        eff_solver="$solver_id"
      fi ;;
  esac

  # Cache key: SHA-256 of CBMC version, solver, flags, function name, and the translation unit preprocessed with
  # __CPROVER__ and this harness's flags, plus the original source. Abort if preprocessing fails rather than
  # deriving a key from truncated output.
  pp_file="$FEMU_SCRATCH/pp_${fn}.i"
  # shellcheck disable=SC2086
  if ! "$cc_pre" -E -P -D__CPROVER__ $INC_FLAGS $extra_cpp "$src" >"$pp_file"; then
    echo "[cbmc] ERROR: preprocessing $src for $fn failed; cannot derive a cache key" >&2
    exit 1
  fi
  cat "$src" >>"$pp_file"
  digest=$(
    {
      printf 'tool-environment=%s\nchecker=%s\ntmc=%s\ncbmc=%s\nsolver=%s\ncommon=%s\ncpp=%s\nargs=%s\nsrc=%s\nfn=%s\n' \
        "$CBMC_ENV_ID" "$checker_pref" "$TMC_VER" "$CBMC_VER" "$eff_solver" "$COMMON_FLAGS" "$extra_cpp" "$cbmc_args" "$src" "$fn"
      cat "$pp_file"
    } | femu_sha256_stdin
  )
  rm -f "$pp_file"
  if [ -z "$CBMC_ENV_ID" ]; then digest="-"; fi
  femu_schedule "$fn" "$digest" run_cbmc "$solver_flags" "$src" "$fn" "$extra_cpp" "$cbmc_args"
}

FEMU_SUMMARY_RE='^(\*\* [0-9]+ of [0-9]+ failed|(PASS|HIT|FAIL|UNKNOWN) )'
}

register_harnesses() {
# femu-registry-begin: Between here and femu-registry-end is only harness registration. Each entry's cache key includes its own args and inputs, so this block is excluded from the script ID (adding one entry preserves other stamps).

# Submit longest-running harnesses first (wall time is governed by the longest harness).
# The keys of verify_cow_btree.c are one byte and its nodes hold two, so these loops need no more turns than this.
BTREE_ONE_BYTE_KEYS="femu_btree_shared_words.0:1,femu_btree_common_prefix_len.0:2,node_search.0:3,node_measure_prefix.0:3"
BTREE_UPSERT_ARGS="--object-bits 12 --unwindset $BTREE_ONE_BYTE_KEYS,memcmp.0:2,upsert_cow_rec:2,remove_cow_rec:2,node_release.1:7,femu_btree_get_attached.0:2,femu_btree_upsert_attached.0:2 --unwind 4"
BTREE_SNAP_ARGS="--object-bits 12 --unwindset $BTREE_ONE_BYTE_KEYS,upsert_cow_rec:1,remove_cow_rec:1,node_release.1:2,femu_btree_get_attached.0:1,femu_btree_upsert_attached.0:1 --unwind 6"
# One two-key leaf per Storage family. Keep the full key comparison and unwind checks on every path.
STORAGE_CAPTURE_ARGS="--drop-unused-functions --slice-formula --max-field-sensitivity-array-size 8 --symex-cache-dereferences --object-bits 12 --unwind 4 --unwindset remove_cow_rec:1,node_release.0:3,node_release.1:2,femu_btree_range_scan.0:3,femu_btree_range_scan.1:1,scan_descend.0:1,scan_next_leaf.0:1,femu_svc_find.0:8,femu_btree_shared_words.0:6,femu_btree_common_prefix_len.0:9,strlen.0:7"

# Start proofs with a measured median of at least one minute first. Keep the same solver and bounds for each entry.
harness verification/cbmc/verify_http1_framing.c proof_transfer_codings 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 11 --unwindset http1_quoted_string_end.0:1,http1_parameters_valid.0:2"
harness verification/cbmc/verify_http1_framing.c proof_transfer_codings_quoted 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 8"
harness verification/cbmc/verify_remote_config.c proof_remote_config_slot 0 "" "--unwind 2"
harness verification/cbmc/verify_btree_storage_capture.c proof_storage_default_capture_version 0 "-Inative/pubsub" "$STORAGE_CAPTURE_ARGS,memcmp.0:36,femu_bytes_eq.0:36"
harness verification/cbmc/verify_btree_cow.c proof_cow_btree_remove_rebalance 0 "" \
  "--object-bits 12 --unwindset $BTREE_ONE_BYTE_KEYS,memcmp.0:2,upsert_cow_rec:2,remove_cow_rec:1,node_release.1:7,femu_btree_get_attached.0:2,femu_btree_upsert_attached.0:2 --unwind 4"
harness verification/cbmc/verify_ps_delivery.c proof_ps_delivery_backoff 0 "-Inative/pubsub" "--object-bits 12 --unwind 66"
harness verification/cbmc/verify_ps_delivery.c proof_ps_delivery_ack_index 1 "-Inative/pubsub" "--object-bits 12 --unwind 9 --unwindset femu_ps_ct_equal.0:21"
# Avoid merging the rule and allocation branches into one large SAT instance.
harness verification/cbmc/verify_rtdb_rules_eval.c proof_rtdb_rules_eval_write 0 "-DCBMC_RTDB_RULES_ABSTRACT_RUN" "--paths lifo --drop-unused-functions --slice-formula --unwind 6 --unwindset femu_arena_init_bounded.0:17,strlen.0:10"
harness verification/cbmc/verify_rtdb_regex_optional_concat.c proof_rtdb_regex_accepts 0 "-Inative/rtdb" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_rtdb_regex_optional_concat.c proof_rtdb_regex_empty_match 0 "-Inative/rtdb" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_rtdb_regex_optional_concat.c proof_rtdb_regex_optional_range_chain 0 "-Inative/rtdb" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_btree_cow.c proof_cow_btree_upsert_split 0 "" "$BTREE_UPSERT_ARGS"
harness verification/cbmc/verify_cel_report.c proof_cel_report 0 "" "--object-bits 14 --unwind 36"
harness verification/cbmc/verify_cel_report.c proof_cel_render 0 "" "--object-bits 14 --unwind 5"
harness verification/cbmc/verify_re2_diagnostic.c proof_re2_diagnostic 0 "" "--object-bits 12 --unwind 5"
harness verification/cbmc/verify_re2_diagnostic.c proof_re2_cause 0 "" "--object-bits 12 --unwind 5"
harness verification/cbmc/verify_re2_cel.c proof_re2_sparse_and_nfa 0 "" "--object-bits 12 --unwind 5 --slice-formula --no-sat-preprocessor"
harness verification/cbmc/verify_btree_storage_capture.c proof_storage_default_capture_object 0 "-Inative/pubsub" "$STORAGE_CAPTURE_ARGS,memcmp.0:15,femu_bytes_eq.0:15"
harness verification/cbmc/verify_btree_storage_capture.c proof_storage_default_capture_config 0 "-Inative/pubsub" "$STORAGE_CAPTURE_ARGS,memcmp.0:11,femu_bytes_eq.0:11"
# A strict SAML configuration and its creation sequence are published together.
harness verification/cbmc/verify_btree_saml_config.c proof_auth_saml_config_atomic_create 0 "-Inative/rtdb" \
  "--slice-formula --memory-leak-check --object-bits 12 --unwind 4 --unwindset spec_key_word.0:9,spec_common_prefix_len.0:12,strlen.0:24,memcmp.0:24,upsert_cow_rec:2,remove_cow_rec:2,node_release.1:7,femu_btree_get_attached.0:2,femu_btree_upsert_attached.0:2"
harness verification/cbmc/verify_btree_cow.c proof_cow_btree_snapshot_overwrite 0 "" "$BTREE_SNAP_ARGS"
harness verification/cbmc/verify_json_crypto.c proof_crypto_standard_alphabet 0 "" "--object-bits 12"
harness verification/cbmc/verify_json_crypto.c proof_rsa_public_inputs 0 "" "--object-bits 12 --unwind 10 --unwindset memcmp.0:1025"
harness verification/cbmc/verify_json_crypto.c proof_blocking_seed_stream 0 "" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 66"
harness verification/cbmc/verify_json_crypto.c proof_crypto_ct_and_b64url 0 "" "--object-bits 12 --unwind 5"

harness verification/cbmc/verify_btree_cow.c proof_cow_btree_upsert_leaf 0 "" "$BTREE_UPSERT_ARGS"
harness verification/cbmc/verify_btree_cow.c proof_cow_btree_upsert_empty 0 "" "$BTREE_UPSERT_ARGS"
harness verification/cbmc/verify_cow_btree.c proof_cow_btree_attached_value 0 "" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 4"
harness verification/cbmc/verify_cow_btree.c proof_cow_btree_attached_separator 0 "" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 4"
harness verification/cbmc/verify_cow_btree.c proof_cow_btree_snapshot_view 0 "" "$BTREE_SNAP_ARGS"
harness verification/cbmc/verify_cow_btree.c proof_cow_btree_checkpoint_admission 0 "" "--object-bits 12 --unwind 8 --unwindset memcmp.0:256"
harness verification/cbmc/verify_btree_cow.c proof_cow_btree_snapshot_remove 0 "" "$BTREE_SNAP_ARGS"

# The node search over keys that share 0, 8, 9 or 64 bytes, compared with a plain scan of the sorted keys.
BTREE_SEARCH_ARGS="--object-bits 12 --drop-unused-functions --slice-formula --max-field-sensitivity-array-size 80 --unwindset memcmp.0:68"
harness verification/cbmc/verify_btree_search.c proof_btree_node_search_0 0 "" "$BTREE_SEARCH_ARGS --unwind 12"
harness verification/cbmc/verify_btree_search.c proof_btree_node_search_8 0 "" "$BTREE_SEARCH_ARGS --unwind 12"
harness verification/cbmc/verify_btree_search.c proof_btree_node_search_9 0 "" "$BTREE_SEARCH_ARGS --unwind 12"
harness verification/cbmc/verify_btree_search.c proof_btree_node_search_64 0 "" "$BTREE_SEARCH_ARGS --unwind 68"
harness verification/cbmc/verify_btree_search.c proof_btree_node_search_outside 0 "" "$BTREE_SEARCH_ARGS --unwind 12"
# The byte kernels as verify_btree_cow.c replaces them, against the kernels themselves.
harness verification/cbmc/verify_btree_cow.c proof_btree_short_key_kernels 0 "" "$BTREE_UPSERT_ARGS"
harness verification/cbmc/verify_btree_saml_config.c proof_btree_saml_key_kernels 0 "-Inative/rtdb" "--object-bits 12 --drop-unused-functions --unwind 13"

harness verification/cbmc/verify_arena.c proof_arena_lifecycle 0 "" "--object-bits 12 --unwind 4"
harness verification/cbmc/verify_utf8_path.c proof_utf8_rfc3629_equiv 0 "" "--unwind 8"
harness verification/cbmc/verify_utf8_path.c proof_firestore_id_safety 0 "" "--unwind 8"
harness verification/cbmc/verify_order_key.c proof_order_key_bounds 0 "" "--unwind 12"
harness verification/cbmc/verify_order_key.c proof_order_key_references 0 "" "--unwind 12"
harness verification/cbmc/verify_order_key.c proof_order_key_numeric_id 0 "" "--unwind 12"
harness verification/cbmc/verify_json_crypto.c proof_crypto_task_base64 0 "" "--object-bits 12 --unwind 5"
harness verification/cbmc/verify_json_number_kind.c proof_json_number_kinds_with_options 0 "-DFEMU_SCALAR_SCANS" "--object-bits 12 --unwind 4 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_google_json.c proof_google_json_path 0 "" "--unwind 6 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rest_json.c proof_rest_json_positions 0 "" "--object-bits 12 --unwind 6 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_json_crypto.c proof_json_escape_bounds 0 "" "--object-bits 12 --unwind 4"
harness verification/cbmc/verify_json_crypto.c proof_json_decimal_append 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_json_number_kind.c proof_json_single_digit_number_kind 0 "-DFEMU_SCALAR_SCANS" "--unwind 4 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_clock_wire.c proof_vclock_monotonic_and_timers 0 "" "--object-bits 12 --unwind 5"
harness verification/cbmc/verify_clock_wire.c proof_h2_grpc_and_hpack_wire 0 "" "--object-bits 12 --unwind 7"
harness verification/cbmc/verify_clock_wire.c proof_grpc_unary_metadata_capacity 0 "" "--object-bits 12 --unwind 4 --unsigned-overflow-check"
harness verification/cbmc/verify_clock_wire.c proof_grpc_read_nanos_class 0 "" "--object-bits 12 --unwind 4"
harness verification/cbmc/verify_config_schema.c proof_config_schema_release_number 0 "-Inative/pubsub" "--object-bits 12 --unwind 10"
harness verification/cbmc/verify_clock_wire.c proof_rest_path_and_pct_safety 0 "" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_pipeline_window.c proof_pipeline_window 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_pipeline_segment.c proof_pipeline_segment 0 "" "--unwind 10"
harness verification/cbmc/verify_finite.c proof_finite_binary64 0 "" "--unwind 1"
harness verification/cbmc/verify_pipeline_percent.c proof_pipeline_percent 0 "" "--unwind 2"
harness verification/cbmc/verify_pipeline_batch.c proof_pipeline_batch 0 "" "--unwind 2"
harness verification/cbmc/verify_pipeline_grpc_reference.c proof_pipeline_grpc_reference 0 "-DFEMU_SCALAR_SCANS" "--paths lifo --drop-unused-functions --slice-formula --object-bits 16 --unwind 7 --unwindset strlen.0:40,memcmp.0:40,__builtin___vsnprintf_chk.1:32,vsnprintf.1:32"
harness verification/cbmc/verify_pipeline_grpc_plain.c proof_pipeline_grpc_plain 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 7 --unwindset strlen.0:40,memcmp.0:40"
harness verification/cbmc/verify_pipeline_grpc_integer_safety.c proof_pipeline_grpc_integer_safety 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 7 --unwindset __builtin___vsnprintf_chk.1:80,vsnprintf.1:80"
harness verification/cbmc/verify_pipeline_grpc_map_entry.c proof_pipeline_grpc_map_entry 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 8"
harness verification/cbmc/verify_pipeline_grpc_map_entry.c proof_pipeline_grpc_map_entry_fixture 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 16"
harness verification/cbmc/verify_pipeline_grpc_map_entry.c proof_pipeline_grpc_map_entry_repeated 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 16"
harness verification/cbmc/verify_pipeline_grpc_map_entry.c proof_pipeline_grpc_map_entry_empty 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 8"
harness verification/cbmc/verify_unicode.c proof_unicode_utf8 0 "" "--drop-unused-functions --unwind 5"
harness verification/cbmc/verify_unicode.c proof_unicode_tables 0 "" "--drop-unused-functions --slice-formula --unwind 6"
harness verification/cbmc/verify_pipeline_week.c proof_pipeline_week 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_pipeline_remove.c proof_pipeline_remove 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 10"
harness verification/cbmc/verify_pipeline_remove.c proof_pipeline_missing_child 0 "-DFEMU_SCALAR_SCANS -DFEMU_PROVE_MISSING_CHILD" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 3"
harness verification/cbmc/verify_fn_remote_config.c proof_fn_remote_config 0 "" "--unwind 8 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_remote_publish.c proof_functions_remote_publish 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_pipeline_value_wire.c proof_pipeline_value_wire 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --unwind 7"
harness verification/cbmc/verify_pipeline_option_names.c proof_pipeline_option_names 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --unwind 2"
harness verification/cbmc/verify_pipeline_sort_name.c proof_pipeline_sort_name 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 7 --unwindset strlen.0:40,memcmp.0:40,__builtin___vsnprintf_chk.1:32,vsnprintf.1:32"
harness verification/cbmc/verify_pipeline_sort_name.c proof_pipeline_sort_direction 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 7 --unwindset strlen.0:40,memcmp.0:40,__builtin___vsnprintf_chk.1:32,vsnprintf.1:32,femu_utf8_validate.1:12,scan_json_plain_run.1:12"
harness verification/cbmc/verify_pipeline_plain_name.c proof_pipeline_plain_name 0 "" "--unwind 7"
harness verification/cbmc/verify_firestore_created_time.c proof_firestore_created_time 0 "" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 5"
harness verification/cbmc/verify_pipeline_plain_path.c proof_pipeline_plain_path 0 "" "--object-bits 16 --unwind 7"
harness verification/cbmc/verify_pipeline_geopoint.c proof_pipeline_geopoint 0 "" "--object-bits 16 --unwind 6"
harness verification/cbmc/verify_fs_rules_compile_diagnostic.c proof_fs_rules_compile_diagnostic 0 "" ""
harness verification/cbmc/verify_fs_rest_json_syntax.c proof_fs_rest_json_syntax 0 "" "--unwind 11"
harness verification/cbmc/verify_fs_rest_json_syntax.c proof_fs_rest_json_caret 0 "" ""
harness verification/cbmc/verify_json_esf.c proof_json_esf_window 0 "" "--drop-unused-functions"
harness verification/cbmc/verify_json_esf.c proof_json_esf_lex 0 "" "--drop-unused-functions --unwind 6"
harness verification/cbmc/verify_fs_rest_json_syntax.c proof_fs_rest_json_invalid_utf8 0 "" "--unwind 4"
harness verification/cbmc/verify_query_parameter_count.c proof_query_parameter_count 0 "" "--unwind 8 --unsigned-overflow-check"
harness verification/cbmc/verify_re2_cel.c proof_cel_kleene_and_budget 0 "" "--object-bits 12 --unwind 5"
harness verification/cbmc/verify_tx_agg.c proof_tx_agg_and_pal_kernels 0 "" "--object-bits 12 --unwind 4"
harness verification/cbmc/verify_functions_storage_endpoint.c proof_functions_storage_endpoint 0 "" "--unwind 3 --unsigned-overflow-check"
harness verification/cbmc/verify_ui_service_selection.c proof_ui_service_selection 0 "-Inative/ui" "--unwind 1"
harness verification/cbmc/verify_fs_override.c proof_fs_override 0 "" "--unwind 1"
harness verification/cbmc/verify_hosting.c proof_hosting 0 "-Inative/hosting" "--unwind 1"
harness verification/cbmc/verify_hub_policy.c proof_hub_policy 0 "-Inative/io" "--unwind 1"
harness verification/cbmc/verify_ui_index.c proof_ui_index 0 "-Inative/ui" "--unwind 1"
harness verification/cbmc/verify_ui_console.c proof_ui_console 0 "-Inative/ui" "--unwind 1"
harness verification/cbmc/verify_storage_payload.c proof_storage_payload 0 "" "--unwind 68 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_storage_copy_empty.c proof_storage_copy_empty 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_storage_optional_text.c proof_storage_optional_text 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fn_subscription.c proof_fn_subscription 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_ps_provision.c proof_ps_provision 0 "-Inative/pubsub" "--unsigned-overflow-check"
harness verification/cbmc/verify_ps_schedule.c proof_ps_schedule 0 "-Inative/pubsub" "--unsigned-overflow-check"
harness verification/cbmc/verify_calendar_duration.c proof_calendar_duration 0 "-Inative/pubsub" "--object-bits 12 --unwind 10 --unsigned-overflow-check"
harness verification/cbmc/verify_ps_schedule_id.c proof_ps_schedule_id 0 "-Inative/pubsub" "--unsigned-overflow-check"
harness verification/cbmc/verify_ps_event_bridge.c proof_ps_event_bridge 0 "-Inative/pubsub" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_rtdb_params.c proof_rtdb_param_capacity 0 "" "--unwind 8"
harness verification/cbmc/verify_fn_mask.c proof_fn_mask 0 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_fn_event_format.c proof_fn_event_format 0 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_fn_mask_point.c proof_fn_mask_point 0 "" "--object-bits 16 --unwind 3 --unsigned-overflow-check"
harness verification/cbmc/verify_wc_target_order.c proof_wc_target_order 0 "" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_stream_epoch.c proof_stream_epoch 0 "" ""
harness verification/cbmc/verify_auth_totp.c proof_auth_totp 0 "" ""
harness verification/cbmc/verify_firestore_location.c proof_firestore_location 0 "" ""
harness verification/cbmc/verify_fs_query_limits.c proof_fs_query_limits 0 "" "--z3"
harness verification/cbmc/verify_auth_quota.c proof_auth_quota 0 "" ""
harness verification/cbmc/verify_auth_blocking.c proof_auth_blocking 0 "" ""
harness verification/cbmc/verify_auth_overrides.c proof_auth_overrides 0 "" ""
harness verification/cbmc/verify_functions_task_run_now.c proof_functions_task_run_now 0 "" "--object-bits 12 --unwind 6 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fn_selected_hosts.c proof_fn_selected_hosts 0 "" "--unwind 3 --unsigned-overflow-check"
harness verification/cbmc/verify_reentrant_control.c proof_reentrant_control 0 "" "--unwind 1"
harness verification/cbmc/verify_firebase_project_alias.c proof_firebase_project_alias 0 "" "--unwind 1 --unsigned-overflow-check"
harness verification/cbmc/verify_wc_target_capacity.c proof_wc_target_capacity 0 "" "--unwind 3 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_wc_target_capacity.c proof_wc_target_growth 0 "" "--unwind 3 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_cli_port_flags.c proof_cli_port_flags 0 "" "--unwind 10 --unsigned-overflow-check"
harness verification/cbmc/verify_listen_backlog.c proof_listen_backlog 0 "" "--unwind 8 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_listen_ids.c proof_listen_ids 0 "" "--unwind 6 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_listen_query.c proof_listen_query 0 "" "--unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_cli_exec.c proof_cli_exec 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_cli_up_banner.c proof_cli_up_banner 0 "" "--unwind 2"
harness verification/cbmc/verify_cli_only.c proof_cli_only 0 "-Inative/pubsub" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_control_diagnostics.c proof_control_diagnostics 0 "" "--drop-unused-functions --slice-formula --unwind 20 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_restore_reply.c proof_restore_reply 0 "" "--drop-unused-functions --slice-formula --unwind 65 --unsigned-overflow-check"
harness verification/cbmc/verify_appcheck_service_fields.c proof_appcheck_service_fields 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --unwind 12 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_task_lookup.c proof_functions_task_lookup 0 "" "--object-bits 12 --unwind 8 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_functions_task_route.c proof_functions_task_route 0 "" "--unwind 9 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_control_view.c proof_functions_control_view 0 "" "--unwind 10 --unsigned-overflow-check"
harness verification/cbmc/verify_auth_email_case.c proof_auth_email_case 0 "-Inative/pubsub" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 16"
harness verification/cbmc/verify_auth_email_links.c proof_auth_email_links 0 "-Inative/pubsub" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 16"
harness verification/cbmc/verify_storage_metadata.c proof_storage_metadata_header 0 "" "--unwind 10 --unsigned-overflow-check"
harness verification/cbmc/verify_listen_filter.c proof_listen_filter 0 "" "--unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_listen_unary.c proof_listen_unary 0 "" "--unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_auth_admin_query.c proof_auth_admin_query 0 "" "--unwind 8"
harness verification/cbmc/verify_cli_auth_file_defaults.c proof_cli_auth_file_defaults 0 "" "--z3"
harness verification/cbmc/verify_cli_auth_file_providers.c proof_cli_auth_file_providers 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_auth_updated_settings.c proof_auth_updated_settings 0 "" "--unsigned-overflow-check --unwind 2"
harness verification/cbmc/verify_functions_schedule_precision.c proof_functions_schedule_precision 0 "" "--unwind 3"
harness verification/cbmc/verify_fn_schedule_limits.c proof_fn_schedule_limits 0 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_fn_schedule_retry.c proof_fn_schedule_retry 1 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_fs_aggregation_order.c proof_fs_aggregation_order 0 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_rest_unary.c proof_rest_unary 0 "" "--unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_partition_unary.c proof_partition_unary 0 "" "--unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_grpc_partition.c proof_grpc_partition 0 "" "--unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_cli_config_number.c proof_cli_config_number 0 "" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_cli_toml_number.c proof_cli_toml_number 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_toml_text.c proof_toml_text 0 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_toml_datetime.c proof_toml_datetime 0 "" "--unwind 7 --unsigned-overflow-check"
harness verification/cbmc/verify_source_display.c proof_source_display 0 "" "--unwind 1"
harness verification/cbmc/verify_auth_signin_config.c proof_auth_signin_config 0 "" "--unwind 20"
harness verification/cbmc/verify_auth_domain.c proof_auth_domain 0 "" "--unwind 67"
harness verification/cbmc/verify_auth_password_policy.c proof_auth_password_policy 0 "" ""
harness verification/cbmc/verify_cli_auth_attribute_numbers.c proof_cli_auth_attribute_numbers 0 "" "--unwind 2"
harness verification/cbmc/verify_toml_tables.c proof_toml_selection 0 "" "--drop-unused-functions --unwind 5"
harness verification/cbmc/verify_toml_tables.c proof_toml_table_rows 0 "" "--paths lifo --object-bits 12 --drop-unused-functions --slice-formula --unwind 5 --unwindset toml_serialize.0:3,memcmp.0:10,check_rows.0:45,strlen.0:10,tb_put_json_string.0:10 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_cli_auth_file_attributes.c proof_cli_auth_file_attributes 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_storage_event_data.c proof_storage_event_data 0 "" "--unwind 3 --unsigned-overflow-check"
harness verification/cbmc/verify_cli_config_notes.c proof_cli_config_notes 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --unwind 6 --unwindset strchr.0:15,strlen.0:15,femu_arena_init_bounded.0:17,femu_format_put.0:15 --slice-formula --unsigned-overflow-check"
harness verification/cbmc/verify_functions_await_options.c proof_functions_await_options 0 "" "--unwind 10 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_functions_named_wait.c proof_functions_named_wait 0 "" "--unsigned-overflow-check --unwind 4"
harness verification/cbmc/verify_functions_event_trace.c proof_functions_event_trace 0 "" "--unwind 34 --unsigned-overflow-check"
harness verification/cbmc/verify_appcheck_config_text.c proof_appcheck_config_values 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --unwind 18 --unsigned-overflow-check"
harness verification/cbmc/verify_appcheck_config_text.c proof_appcheck_config_text 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --unwind 25 --unsigned-overflow-check"
harness verification/cbmc/verify_pubsub_project_reset.c proof_pubsub_project_reset 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 4 --unwindset strlen.0:17,memcmp.0:17 --unsigned-overflow-check --memory-leak-check"
harness verification/cbmc/verify_pubsub_snapshot_clock.c proof_pubsub_snapshot_clock 0 "-Inative/pubsub -Inative/ui" "--object-bits 12 --unsigned-overflow-check --unwind 7 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_appcheck_fields.c proof_appcheck_fields 0 "" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_upload_type.c proof_storage_upload_type 0 "" "--unwind 12 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_multipart_type.c proof_storage_multipart_type 0 "-Inative/pubsub -Inative/ui" "--unwind 53 --unwindset parse_multipart_two_parts.0:53,parse_multipart_two_parts.1:3,parse_multipart_two_parts.2:3,parse_multipart_two_parts.3:3 --unsigned-overflow-check"
harness verification/cbmc/verify_control_port_pick.c proof_control_port_pick 0 "" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_auth_mfa_batch.c proof_auth_mfa_batch 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 4 --unwindset memcmp.0:17,strlen.0:17,strcmp.0:75"
harness verification/cbmc/verify_auth_batch_millis.c proof_auth_batch_millis 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_auth_batch_sanity.c proof_auth_batch_sanity 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_auth_mfa_shapes.c proof_auth_mfa_shapes 0 "-Inative/pubsub" "--object-bits 12 --drop-unused-functions --slice-formula --unwind 4 --unwindset memcmp.0:17,strlen.0:17,strcmp.0:75"
harness verification/cbmc/verify_appcheck_runtime_id.c proof_appcheck_runtime_id 0 "" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_retry_idle.c proof_functions_retry_idle 0 "" "--object-bits 12 --unwind 5 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_functions_task_manual_state.c proof_functions_task_manual_state 0 "" "--object-bits 12 --unwind 6 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_cli_doctor.c proof_cli_doctor 0 "" "--unwind 1 --unsigned-overflow-check"
harness verification/cbmc/verify_cli_init.c proof_cli_init 0 "" "--unwind 1 --unsigned-overflow-check"
harness verification/cbmc/win32_poll.c proof_win32_poll 0 "" "--unwind 1"
harness verification/cbmc/verify_listener_selection.c proof_listener_selection 0 "" "--unwind 1 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_config_port.c proof_storage_config_port 0 "-Inative/pubsub -Inative/hosting" "--unwind 4 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_targets.c proof_storage_targets 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_copy_generation.c proof_storage_copy_generation 0 "-Inative/pubsub -Inative/ui" "--unwind 20"
harness verification/cbmc/verify_storage_version_target.c proof_storage_version_target 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_storage_shared_put.c proof_storage_shared_put 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_storage_entry.c proof_storage_entry 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_auth_accounts_document.c proof_auth_accounts_document 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_auth_factor_year.c proof_auth_factor_year 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fn_message_data.c proof_fn_message_data 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_functions_retry_defaults.c proof_functions_retry_defaults 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_functions_retry_gaps.c proof_functions_retry_gaps 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_functions_python.c proof_functions_python 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_functions_clock_mode.c proof_functions_clock_mode 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_cli_auth_mfa_diagnostic.c proof_cli_auth_mfa_diagnostic 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_storage_list_cursor.c proof_storage_list_cursor 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_unserved.c proof_functions_unserved 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fn_database.c proof_fn_database 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fn_message_ids.c proof_fn_message_ids 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_cli_hub_clients.c proof_cli_hub_clients 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_config_show_filter.c proof_config_show_filter 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_http1_errors.c proof_http1_errors 0 "" "--unwind 12 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_http_budget.c proof_storage_http_budget_target 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_http_budget.c proof_storage_chunk_progress 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_auth.c proof_storage_spill_bounds 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_auth.c proof_storage_auth_and_pal_kernels 0 "" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_storage_auth.c proof_storage_first_unfolded_index 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_auth.c proof_storage_replay_prefix 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_auth.c proof_storage_patch_blank_position 0 "" "--unwind 6 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_worker_logs.c proof_functions_worker_log_retention 0 "" \
  "--object-bits 12 --unwind 5 --memory-leak-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_functions_activity.c proof_functions_activity 0 "" "--object-bits 12 --unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_functions_ui_history.c proof_functions_ui_history_retention 0 "" \
  "--object-bits 12 --unwind 5 --memory-leak-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_functions.c proof_functions_dotenv_space_width 0 "" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_dotenv_skip 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6 --drop-unused-functions"
harness verification/cbmc/verify_http_sig_fixture.c proof_http_sig_fixture 0 "" "--object-bits 12 --unwind 9 --drop-unused-functions"
harness verification/cbmc/verify_functions.c proof_functions_outbox_and_pal_kernels 0 "" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_option_conversions 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_lease_due 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_lease_selected 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_rate_refill 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_stat_buckets 0 "-DCBMC_LINK_FUNCTIONS_C -DFEMU_TASK_STAT_BUCKETS=4" "--object-bits 12 --unwind 8"
harness verification/cbmc/verify_functions.c proof_functions_task_cancel_pending 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_long_name_transfer 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6 --unwindset strlen.0:72,strcmp.0:72"
harness verification/cbmc/verify_functions.c proof_functions_task_strict_fields 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 16"
harness verification/cbmc/verify_functions.c proof_functions_task_retry_ignores_initial_schedule 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_pending_retry_expires 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_functions.c proof_functions_task_backoff 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 8"
harness verification/cbmc/verify_functions.c proof_functions_task_deadline_ms 0 "-DCBMC_LINK_FUNCTIONS_C" "--object-bits 12 --unwind 24"
harness verification/cbmc/verify_logging.c proof_logging 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_ws.c proof_ws_unmask_and_encode 0 "" "--object-bits 12 --unwind 17"
harness verification/cbmc/verify_ws.c proof_ws_decode_frame 0 "" "--object-bits 12 --unwind 17"
# Realtime Database keys: the UTF-16 order, integer keys against the reference's algorithm, and the key order.
harness verification/cbmc/verify_rtdb_key.c proof_rtdb_utf16_rank_order 0 "" "--unwind 3"
harness verification/cbmc/verify_rtdb_key.c proof_rtdb_utf16_cmp 0 "" "--unwind 7"
harness verification/cbmc/verify_rtdb_key.c proof_rtdb_name_compare_antisymmetric 0 "" "--unwind 6"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_as_f64 0 "" "--float-overflow-check --nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_as_priority 0 "" "--float-overflow-check --nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_eq 0 "" "--float-overflow-check --nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_from_f64 0 "" "--float-overflow-check --nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_increment_ii 1 "" "--nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_increment_id 1 "" "--nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_increment_di 1 "" "--nan-check"
harness verification/cbmc/verify_rtdb_number.c proof_rtdb_number_increment_dd 1 "" "--nan-check"
harness verification/cbmc/verify_rtdb_tree_number.c proof_rtdb_tree_number_roundtrip 0 "" "--drop-unused-functions --unwind 9"
harness verification/cbmc/verify_rtdb_rules_eval.c proof_rtdb_eval_v_num 0 "-DCBMC_RTDB_RULES_ABSTRACT_RUN" "--drop-unused-functions"
# 13-byte keys over six symbols: over 15 minutes with the built-in MiniSat, so it goes to the external solver.
harness verification/cbmc/verify_rtdb_key.c proof_rtdb_key_as_int 1 "" "--unwind 15"
# Realtime Database tree keys: the byte order of the encoded segments is the key order, and decoding inverts encoding.
harness verification/cbmc/verify_rtdb_tree.c proof_rtdb_tree_lead_bijection 0 "" "--unwind 3"
harness verification/cbmc/verify_rtdb_tree.c proof_rtdb_tree_segment_order 0 "" "--unwind 15"
harness verification/cbmc/verify_rtdb_tree.c proof_rtdb_tree_segment_order_int 0 "" "--unwind 15"
harness verification/cbmc/verify_rtdb_tree.c proof_rtdb_tree_segment_round_trip 0 "" "--unwind 17"
# Realtime Database node hashes and queries: the base64 and the number text of a hash, the order of index values, and the bounds of a range.
harness verification/cbmc/verify_rtdb_hash.c proof_rtdb_hash_base64_round_trip 0 "" "--unwind 22"
harness verification/cbmc/verify_rtdb_hash.c proof_rtdb_hash_double_text 0 "" "--unwind 24"
harness verification/cbmc/verify_rtdb_hash.c proof_rtdb_hash_integer_text 0 "" "--unwind 24"
harness verification/cbmc/verify_rtdb_query_prefix.c proof_rtdb_query_key_prefix 0 "-Inative/rtdb" "--unwind 5"
harness verification/cbmc/verify_rtdb_query.c proof_rtdb_query_index_order 0 "" "--unwind 8"
harness verification/cbmc/verify_rtdb_query.c proof_rtdb_query_bounds_split 0 "" "--unwind 8"
harness verification/cbmc/verify_rtdb_regex_optional_concat.c proof_rtdb_regex_optional_range_shape 0 "-Inative/rtdb" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_rtdb_regex_optional_concat.c proof_rtdb_regex_optional_range_guard 0 "-Inative/rtdb" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_rtdb_finite.c proof_rtdb_finite_shape 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_finite.c proof_rtdb_finite_guard 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula --z3"
harness verification/cbmc/verify_rtdb_runs.c proof_rtdb_runs_alignment 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_runs.c proof_rtdb_runs_shape 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_runs.c proof_rtdb_runs_merge 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_runs.c proof_rtdb_runs_targets 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_tail.c proof_rtdb_tail_source 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_tail.c proof_rtdb_tail_labels 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_tail.c proof_rtdb_tail_step 0 "-Inative/rtdb" "--object-bits 12 --unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_tail.c proof_rtdb_tail_failure 0 "-Inative/rtdb" "--object-bits 12 --unwind 3 --memory-leak-check --paths lifo --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_rtdb_finite.c proof_rtdb_finite_reachable 0 "-Inative/rtdb" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 3 --unsigned-overflow-check --memory-leak-check --paths lifo"
harness verification/cbmc/verify_rtdb_regex.c proof_rtdb_regex_count_digits 0 "-Inative/rtdb" "--unwind 2"
# The bounded Java range and remap lookups solve much faster with an external SAT solver.
harness verification/cbmc/verify_rtdb_regex.c proof_rtdb_regex_table_lookup 1 "-Inative/rtdb" "--unwind 6"
harness verification/cbmc/verify_rtdb_regex.c proof_rtdb_regex_utf8_units 0 "-Inative/rtdb" "--unwind 7"
# Realtime Database JSON: the layout of Java's Double.toString against its length kernel, the malformed length of the body decoding.
harness verification/cbmc/verify_rtdb_json.c proof_rtdb_union_width 0 "" "--unwind 2"
harness verification/cbmc/verify_rtdb_json.c proof_rtdb_java_double_layout 0 "" "--unwind 34"
harness verification/cbmc/verify_rtdb_json.c proof_rtdb_body_malformed_len 0 "" "--unwind 7"
# Realtime Database REST: the namespace a request addresses (the tenant boundary), percent escapes, JSONP callbacks.
harness verification/cbmc/verify_rtdb_rest.c proof_rtdb_namespace_ns 0 "" "--unwind 7"
harness verification/cbmc/verify_rtdb_rest.c proof_rtdb_namespace_host 0 "" "--unwind 7"
harness verification/cbmc/verify_rtdb_rest.c proof_rtdb_escapes 0 "" "--unwind 7"
harness verification/cbmc/verify_rtdb_rest.c proof_rtdb_callback 0 "" "--unwind 7"
harness verification/cbmc/verify_rtdb_rest_listens.c proof_rtdb_rest_prepare 0 "" "--object-bits 12 --unwind 6 --unwindset femu_arena_init_bounded.0:17"
# Realtime Database multi-path updates: the keys of an entry below the base, as whole segments within the room.
harness verification/cbmc/verify_rtdb_sse_filtered_owner.c proof_rtdb_sse_filter_query_copy 0 "-Inative/rtdb" "--unwind 5 --unsigned-overflow-check --slice-formula"
harness verification/cbmc/verify_rtdb_sse_filtered_owner.c proof_rtdb_sse_filter_query_copy_numerical_end 0 "-Inative/rtdb" "--unwind 5 --unsigned-overflow-check --slice-formula"
harness verification/cbmc/verify_rtdb_sse_filtered_owner.c proof_rtdb_sse_filter_query_copy_single_bound 0 "-Inative/rtdb" "--unwind 5 --unsigned-overflow-check --slice-formula"
harness verification/cbmc/verify_rtdb_sse_patch.c proof_rtdb_sse_patch_values 0 "-Inative/rtdb" "--unwind 6"
harness verification/cbmc/verify_rtdb_sse_patch.c proof_rtdb_sse_patch_offset 0 "-Inative/rtdb" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_rtdb_update.c proof_rtdb_keys_after 0 "" "--unwind 8"
# The write tree's merge sort over exact buffers: no write past them (the request arena hides one from ASan), stable.
harness verification/cbmc/verify_rtdb_update.c proof_rtdb_merge_sort 0 "" "--unwind 8"
harness verification/cbmc/verify_rtdb_rules.c proof_rtdb_rules_decode_lossy 0 "" "--unwind 7"
harness verification/cbmc/verify_rtdb_rules.c proof_rtdb_rules_unit_escape 0 "" "--unwind 7 --unwindset strlen.0:14,strcmp.0:14"
harness verification/cbmc/verify_rtdb_coverage.c proof_rtdb_coverage 0 "" ""
harness verification/cbmc/verify_rtdb_rules_eval.c proof_rtdb_rules_eval_read 0 "-DCBMC_RTDB_RULES_ABSTRACT_RUN" "--unwind 6 --unwindset femu_arena_init_bounded.0:17,strlen.0:10"
# Pub/Sub protobuf codec: varint writer against the verified reader, key split and scalar kernels, reader safety.
harness verification/cbmc/verify_ps_pb.c proof_ps_pb_varint_roundtrip 0 "-Inative/pubsub" "--object-bits 12 --unwind 12"
harness verification/cbmc/verify_pb_diag.c proof_pb_diag 0 "-Inative/pubsub" "--object-bits 12 --unwind 4 --unwindset consume.0:1,scan.0:3,scan.1:2"
harness verification/cbmc/verify_ps_pb.c proof_ps_pb_scalar_kernels 0 "-Inative/pubsub" "--object-bits 12 --unwind 12"
harness verification/cbmc/verify_ps_pb.c proof_ps_pb_reader_safety 0 "-Inative/pubsub" "--object-bits 12 --unwind 6"
harness verification/cbmc/verify_pwhash.c proof_pwhash_work_bounds 0 "" "--object-bits 12 --unwind 12"
harness verification/cbmc/verify_pwhash.c proof_pwhash_bcrypt_parse 0 "" "--object-bits 12 --unwind 12"
harness verification/cbmc/verify_pwhash.c proof_pwhash_base64 0 "" "--object-bits 12 --unwind 12"
# Pub/Sub registry: the page window, the etag and token encoder, the duration order and the policy counters.
harness verification/cbmc/verify_ps_registry.c proof_ps_registry_page_window 0 "-Inative/pubsub" "--object-bits 12 --unwind 18"
harness verification/cbmc/verify_ps_registry.c proof_ps_registry_base64 0 "-Inative/pubsub" "--object-bits 12 --unwind 18"
harness verification/cbmc/verify_ps_registry.c proof_ps_registry_etag 0 "-Inative/pubsub" "--object-bits 12 --unwind 18"
harness verification/cbmc/verify_ps_registry.c proof_ps_registry_durations_and_counters 0 "-Inative/pubsub" "--object-bits 12 --unwind 18"
# Pub/Sub delivery: saturating time arithmetic, stamps across the two clocks, the retry backoff, the delivery clock, the scalar kernels, and the ack-id index under an arbitrary hash.
harness verification/cbmc/verify_ps_delivery.c proof_ps_delivery_time_arithmetic 0 "-Inative/pubsub" "--object-bits 12 --unwind 22"
harness verification/cbmc/verify_ps_delivery.c proof_ps_delivery_stamps 0 "-Inative/pubsub" "--object-bits 12 --unwind 22"
harness verification/cbmc/verify_ps_delivery.c proof_ps_delivery_clock 0 "-Inative/pubsub" "--object-bits 12 --unwind 22"
harness verification/cbmc/verify_ps_delivery.c proof_ps_delivery_scalar_kernels 0 "-Inative/pubsub" "--object-bits 12 --unwind 22"
# Pub/Sub dead-letter forwarding: the attempt limit and the project number check against the reference's rule (the fraction digits have a complete PAL contract).
# Keep allocation failures on separate paths so empty subscription and seek tables stay concrete.
harness verification/cbmc/verify_ps_scope_registry.c proof_ps_scope_registry_capture 0 "-Inative/pubsub" "--object-bits 12 --unwind 12 --unwindset strlen.0:15,memcmp.0:15 --memory-leak-check --paths lifo"
harness verification/cbmc/verify_ps_scope_registry.c proof_ps_scope_registry_merge 0 "-Inative/pubsub" "--object-bits 12 --unwind 12 --unwindset strlen.0:15,memcmp.0:15 --memory-leak-check"
harness verification/cbmc/verify_ps_scope_clone.c proof_ps_scope_clone 0 "-Inative/pubsub" "--object-bits 12 --unwind 10 --unwindset strlen.0:15,memcmp.0:15 --memory-leak-check"
harness verification/cbmc/verify_ps_rest_unsigned.c proof_ps_rest_unsigned_admission 0 "-Inative/pubsub" "--object-bits 12 --unwind 8 --unwindset strlen.0:40 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_ps_dead_letter.c proof_ps_dead_letter_attempt_limit 0 "-Inative/pubsub" "--object-bits 12 --unwind 24"
harness verification/cbmc/verify_ps_dead_letter.c proof_ps_dead_letter_project_number 0 "-Inative/pubsub" "--object-bits 12 --unwind 24"

# Two-phase Outbox reservation (includes femu_functions.c with small bounds). Bounded per-operation scenario proofs;
# each harness starts from a staged state built with constant-size heap objects (see verify_functions.c for scope).
TWO_PHASE_CPP="-DCBMC_LINK_FUNCTIONS_C \
-DFEMU_FN_ACTIVE_INIT_CAP=2U -DFEMU_FN_TX_INIT_CAP=1U \
-DFEMU_FN_MAX_ACTIVE_RECORDS=2U -DFEMU_FN_MAX_HISTORY_RECORDS=2U \
-DFEMU_FN_MAX_DEAD_LETTERS=2U -DFEMU_FN_MAX_LOG_RECORDS=2U \
-DFEMU_FN_MAX_LOG_MSG_BYTES=16U -DFEMU_FN_LOOP_WARN_THRESHOLD=8U \
-DFEMU_FN_MAX_PATTERN_SEGS=2U -DFEMU_FN_REC_ID_CAP=16U \
-DFEMU_FN_REC_NAME_CAP=16U -DFEMU_FN_REC_TRIG_CAP=16U \
-DFEMU_FN_REC_ERR_CAP=16U"
TWO_PHASE_ARGS="--slice-formula --memory-leak-check --object-bits 12 --unwindset fn_append_lit.0:52,fn_copy_cstr.0:16,femu_fn_outbox_append_log.1:17,strlen.0:9 --unwind 3"
for fn in proof_functions_outbox_stage_add_first proof_functions_outbox_stage_add_grow \
          proof_functions_outbox_stage_add_active_grow proof_functions_outbox_stage_commit \
          proof_functions_outbox_stage_commit_append proof_functions_outbox_stage_cap_boundary proof_functions_outbox_stage_truncate; do
  harness verification/cbmc/verify_functions.c "$fn" 0 "$TWO_PHASE_CPP" "$TWO_PHASE_ARGS"
done

# The Emulator UI's static-file path rules (native/ui).
harness verification/cbmc/verify_ui_path.c proof_ui_path_classify 0 "-Inative/ui" "--unwind 18"
harness verification/cbmc/verify_ui_path.c proof_ui_response_headers 0 "-Inative/ui" "--unwind 40 --drop-unused-functions --slice-formula --unsigned-overflow-check"
harness verification/cbmc/verify_ui_path.c proof_ui_asset_select 0 "-Inative/ui" "--unwind 8 --drop-unused-functions --slice-formula --unsigned-overflow-check"
harness verification/cbmc/verify_ui_path.c proof_ui_index_length 1 "-Inative/ui" "--unsigned-overflow-check"
harness verification/cbmc/verify_ui_request.c proof_ui_forward 0 "-Inative/ui -Inative/rtdb" "--drop-unused-functions --slice-formula --unsigned-overflow-check --unwind 8"
harness verification/cbmc/verify_appcheck_firestore_operation.c proof_appcheck_firestore_operation 0 "" "--unwind 9 --drop-unused-functions --slice-formula"

harness verification/cbmc/verify_fs_rest_mask.c proof_fs_rest_mask 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fs_rest_write_shape.c proof_fs_rest_write_shape 0 "" "--unwind 8 --unsigned-overflow-check"
harness verification/cbmc/verify_fs_rest_precondition.c proof_fs_rest_precondition 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fs_scalar_payload.c proof_fs_scalar_payload 0 "-Inative/pubsub -Inative/ui" "--unwind 26 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_document_name.c proof_fs_document_name 0 "-DFEMU_SCALAR_SCANS" "--unsigned-overflow-check"
harness verification/cbmc/verify_fs_batch_write.c proof_fs_batch_write 0 "-DFEMU_SCALAR_SCANS" "--unwind 26 --unsigned-overflow-check"
harness verification/cbmc/verify_fs_map_key_policy.c proof_fs_map_ascii_key 0 "-DFEMU_SCALAR_SCANS" "--unwind 10 --unsigned-overflow-check"
harness verification/cbmc/verify_fs_map_key_policy.c proof_fs_map_key_policy 0 "-DFEMU_SCALAR_SCANS" "--unsigned-overflow-check"
harness verification/cbmc/verify_fs_reference_diagnostic.c proof_fs_reference_diagnostic 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_fs_exact_sum.c proof_fs_exact_sum 0 "" ""
harness verification/cbmc/verify_storage_mpu.c proof_storage_mpu 0 "-Inative/pubsub -Inative/ui" "--unsigned-overflow-check"
harness verification/cbmc/verify_storage_mpu.c proof_storage_mpu_xml 0 "-Inative/pubsub -Inative/ui" "--unwind 46 --unsigned-overflow-check"
harness verification/cbmc/verify_storage_marker.c proof_storage_marker 0 "" "--unsigned-overflow-check"
harness verification/cbmc/verify_functions_schedule_order.c proof_functions_schedule_order 0 "" "--object-bits 12 --unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_fs_create_bytes.c proof_fs_create_bytes 0 "" "--unwind 67 --unsigned-overflow-check"
harness verification/cbmc/verify_fs_query_cardinality.c proof_fs_query_cardinality 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_create_collection_path.c proof_create_collection_path 0 "" "--unwind 13 --unsigned-overflow-check"
harness verification/cbmc/verify_grpc_appcheck_context.c proof_grpc_appcheck_context 0 "" "--unwind 17 --unsigned-overflow-check"
harness verification/cbmc/verify_grpc_appcheck_context.c proof_grpc_appcheck_method 0 "" "--unwind 34 --unsigned-overflow-check"
harness verification/cbmc/verify_control_browser_refusal.c proof_control_browser_refusal 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unsigned-overflow-check --unwind 52 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_appcheck_ui_summary.c proof_appcheck_ui_summary 0 "" "--unwind 5"

# Firestore's index accounting arithmetic (native/services/femu_fs_index_charge.h): saturation, entry sizes, the
# entry count and budget verdicts, and the per-route delete threshold against the reference's 128-bit product.
for fn in proof_fs_charge_saturation proof_fs_charge_entry_bytes proof_fs_charge_usage proof_fs_charge_delete; do
  harness verification/cbmc/verify_fs_index_charge.c "$fn" 0 "" "--unwind 2"
done

# The HTTP policy shared by the initial SSE head and end of the entity.
harness verification/cbmc/verify_product_initial_stream.c proof_product_initial_stream_policy 0 "" "--unwind 2"
harness verification/cbmc/verify_product_initial_flow.c proof_product_initial_flow 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_product_keepalive.c proof_product_keepalive 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_product_stream_queue.c proof_product_stream_queue 0 "" "--unwind 4 --unsigned-overflow-check --memory-leak-check"

# Identity Platform tenant page size as a signed decimal at both the small and i64 boundaries.
harness verification/cbmc/verify_auth_mfa_import_display.c proof_auth_mfa_import_display 0 "-Inative/rtdb -Inative/pubsub" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 64"
harness verification/cbmc/verify_auth_provider_display_types.c proof_auth_provider_display_types 0 "-Inative/rtdb -Inative/pubsub" "--drop-unused-functions --slice-formula --unwind 56"
harness verification/cbmc/verify_auth_provider_display.c proof_auth_provider_display 0 "-Inative/rtdb -Inative/pubsub" "--drop-unused-functions --slice-formula --unwind 2"
harness verification/cbmc/verify_auth_batch_primary_phones.c proof_auth_batch_primary_phone_uid_policy 0 "-Inative/rtdb -Inative/pubsub" "--drop-unused-functions --slice-formula --unwind 20"
harness verification/cbmc/verify_auth_lookup_string_selectors.c proof_auth_lookup_string_selectors 0 "-Inative/rtdb -Inative/pubsub" "--drop-unused-functions --slice-formula --unwind 2"
harness verification/cbmc/verify_auth_tenant_page_size.c proof_auth_tenant_page_size_short 0 "-Inative/rtdb" \
  "--drop-unused-functions --slice-formula --unwind 6"
harness verification/cbmc/verify_auth_tenant_page_size.c proof_auth_tenant_page_size_boundaries 0 "-Inative/rtdb" \
  "--drop-unused-functions --slice-formula --unwind 30"

# Identity Platform tenant list query keys and independent last-value selection.
harness verification/cbmc/verify_auth_tenant_list_query.c proof_auth_tenant_list_key_escape 0 "-Inative/rtdb" \
  "--drop-unused-functions --slice-formula --unwind 18"
harness verification/cbmc/verify_auth_tenant_list_query.c proof_auth_tenant_list_query_last 0 "-Inative/rtdb" \
  "--drop-unused-functions --slice-formula --unwind 52"

# A selected tenant page token keeps valid percent escapes and replaces malformed UTF-8.
harness verification/cbmc/verify_auth_tenant_page_token.c proof_auth_tenant_page_token_decode 0 "-Inative/rtdb" \
  "--drop-unused-functions --slice-formula --object-bits 8 --unwind 6"

harness verification/cbmc/verify_auth_tenant_page_token.c proof_auth_tenant_page_token_hex_pair 0 "-Inative/rtdb" \
  "--drop-unused-functions --slice-formula --unwind 2"


# Empty batch download page sizes are rejected by the production decimal parser.
harness verification/cbmc/verify_auth_batchget_empty.c proof_auth_batchget_empty_number 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --unwind 2"

# Imported phone factor ID equality for every count through five.
harness verification/cbmc/verify_auth_import_factor_ids.c proof_auth_import_factor_ids 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 7"

# The imported TOTP Base32 profile accepts either ASCII case up to the first padding byte.
harness verification/cbmc/verify_auth_import_totp.c proof_auth_import_totp_secret 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 8"

# Compare primary phone validation with its E.164 grammar on symbolic inputs of up to 17 bytes.
harness verification/cbmc/verify_cli_auth_phone.c proof_cli_auth_phone 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --unwind 18"

# The artifact login parser accepts exactly the final decimal digits inside the signed i64 bounds.
harness verification/cbmc/verify_cli_auth_login_millis.c proof_cli_auth_login_millis 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 22"

# The CLI TOTP artifact adapter rejects all symbolic inputs of up to five bytes.
harness verification/cbmc/verify_cli_auth_artifact_totp.c proof_cli_auth_artifact_totp 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 8"

# The MFA artifact input guard uses the shared UTF-8 control character classifier.
harness verification/cbmc/verify_cli_auth_artifact_totp.c proof_cli_auth_artifact_control_characters 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 6"

harness verification/cbmc/verify_auth_mfa_seed.c proof_auth_mfa_seed_empty 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 6 --unwindset strlen.0:128"

harness verification/cbmc/verify_cli_auth_multi_order.c proof_cli_auth_multi_order 0 "-Inative/rtdb -Inative/pubsub" \
  "--drop-unused-functions --slice-formula --object-bits 12 --unwind 6"

# MFA display ordering over five factors with bounded symbolic timestamps and kinds.
harness verification/cbmc/verify_auth_mfa_display.c proof_auth_mfa_display_order 0 "-Inative/rtdb -Inative/pubsub" \
  "--slice-formula --object-bits 12 --unwind 7"

# Signed OIDC attributes projected into the issued Firebase token (two independently selected members).
harness verification/cbmc/verify_auth_oidc_attributes.c proof_auth_oidc_sign_in_attributes 0 "" \
  "--slice-formula --memory-leak-check --object-bits 12 --unwind 6 --unwindset femu_auth_name_find.0:35,femu_svc_find.0:22,strlen.0:7"

# The Auth route table returns each registered callback at its index and NULL at every other size_t index.
harness verification/cbmc/verify_auth_extra_routes.c proof_auth_extra_routes 0 "-Inative/rtdb -Inative/pubsub" \
  "--slice-formula --object-bits 12 --unwind 2"

# JSON views, owner and sort callbacks, request headers and provider pairs include the production Auth handlers.
harness verification/cbmc/verify_auth_views.c proof_auth_views 0 "-Inative/rtdb -Inative/pubsub" \
  "--slice-formula --object-bits 12 --unwind 4"

# Pending OIDC MFA serialization and per-key restoration with abstract codec and arena contracts.
harness verification/cbmc/verify_oidc_mfa_pending.c proof_oidc_mfa_pending_encode 0 "-Inative/rtdb -Inative/pubsub" \
  "--slice-formula --object-bits 12 --unwind 4 --unwindset strlen.0:30,memcmp.0:30,memcpy.0:96,__builtin___vsnprintf_chk.1:64,vsnprintf.1:64"
harness verification/cbmc/verify_oidc_mfa_pending.c proof_oidc_mfa_pending_restore 0 "-Inative/rtdb -Inative/pubsub" \
  "--slice-formula --object-bits 12 --unwind 4 --unwindset strlen.0:20,memcmp.0:20"

# A stale OIDC reservation ticket leaves a newer entry for the same credential intact.
harness verification/cbmc/verify_auth_oidc_reservation.c proof_auth_oidc_release_exact_reservation 0 "" \
  "--slice-formula --memory-leak-check --object-bits 12 --unwind 4 --unwindset memcmp.0:33,femu_svc_prefix.0:33"

# Strict signed OIDC refresh capacity arithmetic and bounded wire field extents.
harness verification/cbmc/verify_oidc_refresh_attributes.c proof_oidc_refresh_budget 0 "" "--unwind 2"
harness verification/cbmc/verify_oidc_refresh_attributes.c proof_oidc_refresh_split 0 "" "--slice-formula --unwind 15"

# Firestore's WebChannel codec (native/services/femu_fs_webchannel.c): UTF-16 units, decimal width, the u64 parse
# (exact under 20 digits, the u64::MAX boundary at 20) and a frame's layout.
harness verification/cbmc/verify_rtdb_ws.c proof_rtdb_ws_limit 0 "-Inative/rtdb" "--object-bits 12 --unwind 2"
harness verification/cbmc/verify_rtdb_lp.c proof_rtdb_lp_limit 0 "-Inative/rtdb" "--object-bits 12 --unwind 2"
harness verification/cbmc/verify_fs_webchannel.c proof_wc_utf16_units 0 "-Inative/rtdb" "--object-bits 12 --unwind 8"
harness verification/cbmc/verify_fs_webchannel.c proof_wc_decimal_digits 0 "-Inative/rtdb" "--object-bits 12 --unwind 22"
harness verification/cbmc/verify_fs_webchannel.c proof_wc_parse_u64 0 "-Inative/rtdb" "--object-bits 12 --unwind 8"
harness verification/cbmc/verify_fs_webchannel.c proof_wc_parse_u64_bound 0 "-Inative/rtdb" "--object-bits 12 --unwind 22"
harness verification/cbmc/verify_fs_webchannel.c proof_wc_frame 0 "-Inative/rtdb" "--object-bits 12 --unwind 8 --unwindset femu_arena_init_bounded.0:17"

harness verification/cbmc/verify_http_drain.c proof_http_drain_take 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_wc_chunk.c proof_wc_chunk 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 8 --unwindset strlen.0:32 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_wc_write.c proof_wc_write 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 8 --unwindset strlen.0:32 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_wc_write.c proof_wc_write_reset 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 8 --unwindset strlen.0:32 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_wc_listen_policy.c proof_wc_backchannel_cursor 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_pubsub_named_control.c proof_pubsub_named_control_budget 0 "-Inative/pubsub" "--drop-unused-functions --slice-formula --unwind 2"
harness verification/cbmc/verify_reload_delay.c proof_reload_delay 0 "" ""
harness verification/cbmc/verify_rtdb_root.c proof_rtdb_root 0 "" ""
harness verification/cbmc/verify_fs_rest_transaction.c proof_fs_rest_transaction 0 "" ""
harness verification/cbmc/verify_wc_resume_policy.c proof_wc_resume_action 0 "" "--unwind 2"
harness verification/cbmc/verify_wc_resume.c proof_wc_resume_cursor 0 "" "--unwind 2 --unsigned-overflow-check"
harness verification/cbmc/verify_wc_resume.c proof_wc_resume_cover 0 "" "--unwind 5 --unsigned-overflow-check"
harness verification/cbmc/verify_auth_tenant_seed.c proof_auth_tenant_seed 0 "" ""
harness verification/cbmc/verify_auth_provider_seeds.c proof_auth_provider_seeds 0 "" ""
harness verification/cbmc/verify_auth_signup_quota.c proof_auth_signup_quota 0 "" ""
harness verification/cbmc/verify_auth_api_key_policy.c proof_auth_api_key_policy 0 "" ""
harness verification/cbmc/verify_fs_ttl.c proof_fs_ttl 0 "" "--unwind 2"
harness verification/cbmc/verify_fs_bulk_delete.c proof_fs_bulk_delete 0 "" "--unwind 8"
harness verification/cbmc/verify_events_config.c proof_events_config 0 "" ""
harness verification/cbmc/verify_host_guard.c proof_host_guard 0 "" "--unwind 32"
harness verification/cbmc/verify_fs_managed_export.c proof_fs_managed_export 0 "" "--unwind 22"
harness verification/cbmc/verify_fs_admin_catalog.c proof_fsadmin_catalog_reset 0 "-DFEMU_SCALAR_SCANS -Inative/pubsub -Inative/ui -Inative/rtdb -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --object-bits 16 --memory-leak-check"
harness verification/cbmc/verify_fsadmin_managed_wire.c proof_fsadmin_managed_path 0 "" "--unwind 12"
harness verification/cbmc/verify_fsadmin_managed_wire.c proof_fsadmin_managed_scalar 0 "" "--unwind 12"
harness verification/cbmc/verify_fsadmin_managed_wire.c proof_fsadmin_managed_group 0 "" "--unwind 12"
harness verification/cbmc/verify_fsadmin_managed_wire.c proof_fsadmin_managed_alloc 0 "" "--unwind 12"
harness verification/cbmc/verify_grpc_diag.c proof_grpc_diag 0 "" "--object-bits 12 --unwind 12"
harness verification/cbmc/verify_grpc_diag.c proof_grpc_render 0 "" "--object-bits 12 --unwind 100 --unwindset __builtin___vsnprintf_chk.1:513,vsnprintf.1:513"
harness verification/cbmc/verify_pb_binary.c proof_pb_binary 0 "" "--unwind 4"
harness verification/cbmc/verify_pb_binary.c proof_pb_fixed 0 "" "--unwind 9"
harness verification/cbmc/verify_pb_binary.c proof_pb_merge 0 "" "--unwind 1 --unwindset merge.4:3,merge.1:2,emit.1:2,put_number.1:2"
harness verification/cbmc/verify_grpc_diag.c proof_grpc_message_escape 0 "" "--object-bits 12 --unwind 4 --unwindset femu_arena_init_bounded.0:17"
harness verification/cbmc/verify_gson_reader.c proof_gson_step 0 "-DFEMU_SCALAR_SCANS" "--unwind 7 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_gson_reader.c proof_gson_begin 0 "-DFEMU_SCALAR_SCANS -DGSON_BYTES=6" "--unwind 9 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_gson_reader.c proof_gson_finish 0 "-DFEMU_SCALAR_SCANS" "--unwind 7 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_gson_reader.c proof_gson_character 0 "-DFEMU_SCALAR_SCANS -DGSON_BYTES=12" "--unwind 14 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_gson_reader.c proof_gson_path 0 "-DFEMU_SCALAR_SCANS" "--unwind 7 --unwindset strlen.0:80 --object-bits 12 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_own_rtdb.c proof_own_rtdb 0 "-DFEMU_SCALAR_SCANS" "--unwind 4 --unwindset strlen.0:10,__builtin___vsnprintf_chk.1:201,vsnprintf.1:201 --slice-formula"
harness verification/cbmc/own_event.c main 0 "-DFEMU_SCALAR_SCANS" "--unwind 5 --unwindset __builtin___strcpy_chk.0:32,strcpy.0:32 --drop-unused-functions --object-bits 12 --slice-formula"
harness verification/cbmc/own_event.c proof_eventarc_leaf 0 "-DFEMU_SCALAR_SCANS" "--unwind 5 --unwindset __builtin___strcpy_chk.0:32,strcpy.0:32,strchr.0:22 --drop-unused-functions --object-bits 12 --slice-formula"
harness verification/cbmc/verify_hosting_date.c proof_hosting_date 0 "-Inative/hosting -D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unwind 8"
harness verification/cbmc/verify_http1_framing.c proof_content_length 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 7"
harness verification/cbmc/verify_http1_framing.c proof_content_length_limit 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 27"
harness verification/cbmc/verify_http1_framing.c proof_transfer_codings_quoted_comma 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 17 --object-bits 12 --drop-unused-functions --slice-formula --unwindset http1_skip_ows.0:2,http1_token_end.0:9,http1_quoted_string_end.0:4,http1_parameters_valid.0:3,wire_ows_trim_end.0:2,http1_transfer_codings.1:3"
harness verification/cbmc/verify_http1_framing.c proof_unsupported_coding 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 2"
harness verification/cbmc/verify_http1_framing.c proof_transfer_parameters 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 8"
harness verification/cbmc/verify_http1_framing.c proof_quoted_string 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 8"
harness verification/cbmc/verify_http1_framing.c proof_chunk_ext 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 8"
harness verification/cbmc/verify_http1_framing.c proof_absolute_form 0 "-D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700" "--unsigned-overflow-check --unwind 16"
# Compare distance, dot product and scale bits, and check the cosine bounds and rejection cases.
# The sqrt and division circuits are what cost: those harnesses take one component, the dot product two.
harness verification/cbmc/verify_vector_distance.c proof_vector_dot 1 "" "--unwind 3"
for fn in proof_vector_euclidean proof_vector_euclidean_symmetric proof_vector_cosine proof_vector_scale proof_vector_pipeline_cosine; do
  harness verification/cbmc/verify_vector_distance.c "$fn" 1 "-DFEMU_VD_N=1U" "--unwind 2"
done
# end lane prove-services-store
# Functions runtime data and callback dispatch.
harness verification/cbmc/verify_fn_runtime_buffer.c proof_fn_runtime_buffer 0 "-DFEMU_SCALAR_SCANS -Inative/pubsub -Inative/ui -Inative/hosting -Inative/toml -Inative/runner" "--unwind 6 --unsigned-overflow-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fn_runtime_registry.c proof_fn_runtime_registry 0 "-DFEMU_SCALAR_SCANS -Inative/pubsub -Inative/ui -Inative/hosting -Inative/toml -Inative/runner" "--unwind 5 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fn_runtime_callbacks.c proof_fn_runtime_callbacks 0 "-DFEMU_SCALAR_SCANS -Inative/pubsub -Inative/ui -Inative/hosting -Inative/toml -Inative/runner" "--unwind 19 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fn_runtime_callbacks.c proof_fn_runtime_overlap 0 "-DFEMU_SCALAR_SCANS -Inative/pubsub -Inative/ui -Inative/hosting -Inative/toml -Inative/runner" "--unwind 5 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_grpc_fault.c proof_fs_grpc_fault 0 "-DFEMU_SCALAR_SCANS" "--object-bits 16 --unwind 2"
harness verification/cbmc/verify_fs_rpc_scalars.c proof_fs_rpc_scalars 0 "-Inative/pubsub -Inative/ui" "--object-bits 12 --unwind 3 --unwindset FemuPbWire_pb_varint_step.0:6,memcmp.0:9 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_rpc_bindings.c proof_fs_rpc_bindings 0 "-Inative/pubsub -Inative/ui" "--unwind 42 --memory-leak-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_rpc_publication.c proof_fs_rpc_publication 0 "-Inative/pubsub -Inative/ui" "--unwind 4 --memory-leak-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_rpc_resources.c proof_fs_rpc_resources 0 "-Inative/pubsub -Inative/ui" "--unwind 13 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_rpc_result.c proof_fs_rpc_result 0 "-Inative/pubsub -Inative/ui" "--unwind 3 --memory-leak-check --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_fs_grpc_stream_owner.c proof_fs_grpc_stream_context 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_stream_owner.c proof_fs_grpc_listener_links 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_stream_owner.c proof_fs_grpc_stream_release 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_stream_owner.c proof_fs_grpc_known_keys 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_cliops_doctor_values.c proof_cliops_doctor_values 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 4 --unsigned-overflow-check"
harness verification/cbmc/verify_cliops_wait_status.c proof_cliops_wait_status 0 "" "--unwind 1 --unsigned-overflow-check"
harness verification/cbmc/verify_cliops_clock_start.c proof_cliops_clock_start 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 22"
harness verification/cbmc/verify_fs_rpc_frame.c proof_fs_rpc_frame 0 "-Inative/pubsub -Inative/ui" "--unwind 3 --memory-leak-check --z3 --drop-unused-functions --slice-formula"
harness verification/cbmc/verify_pipeline_labels.c proof_pipeline_labels 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 12"
harness verification/cbmc/verify_pipeline_values.c proof_pipeline_values 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 16 --unwind 12"
harness verification/cbmc/verify_rtbdata_number.c proof_rtbdata_number_form 0 "" "--float-overflow-check --nan-check --drop-unused-functions"
harness verification/cbmc/verify_rtbdata_number.c proof_rtbdata_number_like 0 "" "--float-overflow-check --nan-check --drop-unused-functions"
harness verification/cbmc/verify_rtbdata_number.c proof_rtbdata_number_mixed 0 "" "--float-overflow-check --nan-check --drop-unused-functions"
harness verification/cbmc/verify_rtbdata_query.c proof_rtbdata_query_setup 0 "" "--drop-unused-functions --unwind 4"
harness verification/cbmc/verify_rtbdata_query.c proof_rtbdata_query_projection 0 "" "--drop-unused-functions --unwind 4"
harness verification/cbmc/verify_fs_grpc_query_count.c proof_fs_grpc_query_count 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 8 --unwindset fs_json_query_count.0:2,femu_json_object_get.0:2 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_framing.c proof_fs_grpc_reply 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_framing.c proof_fs_grpc_envelope 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_framing.c proof_fs_grpc_filter 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16 --unwindset put_varint.0:1,sbuf_put.0:1"
harness verification/cbmc/verify_fs_grpc_framing.c proof_fs_grpc_read_operation 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16"
harness verification/cbmc/verify_fs_grpc_framing.c proof_fs_grpc_resources 0 "-Inative/pubsub -Inative/ui -Inative/hosting" "--unwind 4 --drop-unused-functions --slice-formula --memory-leak-check --object-bits 16 --unwindset strlen.0:20,memcmp.0:20"
harness verification/cbmc/verify_cliops_loopback.c proof_cliops_loopback 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --object-bits 12 --unwind 17 --unsigned-overflow-check"
harness verification/cbmc/verify_cel_values.c proof_cel_values 0 "" "--object-bits 14 --unwind 5"
harness verification/cbmc/verify_cel_values.c proof_cel_accessors 0 "" "--object-bits 14 --unwind 5"
harness verification/cbmc/verify_cel_values.c proof_cel_comparators 0 "" "--object-bits 14 --unwind 5"
harness verification/cbmc/verify_cel_values.c proof_cel_map_lookup 0 "" "--object-bits 14 --unwind 5"

# Additional bounded proofs
harness verification/cbmc/verify_json_crypto.c proof_ct_slice_eq 0 "" "--drop-unused-functions --slice-formula --unwind 3"
harness verification/cbmc/verify_json_number_kind.c proof_json_object_lookup 0 "-DFEMU_SCALAR_SCANS" "--drop-unused-functions --slice-formula --unwind 4"
harness verification/cbmc/verify_saml_render.c proof_saml_render 0 "" "--drop-unused-functions --slice-formula --unwind 10"
BOUNDED_CPP="-Inative/pubsub -Inative/ui -Inative/hosting -DFEMU_SCALAR_SCANS"
BOUNDED_ARGS="--drop-unused-functions --slice-formula --object-bits 14"
harness verification/cbmc/verify_authcfg_capture.c proof_authcfg_capture 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset ac_capture_app.0:1025"
harness verification/cbmc/verify_authcfg_capture.c proof_authcfg_named_capture 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset ac_capture_app.0:1025"
harness verification/cbmc/verify_authcfg_capture.c proof_authcfg_session_refresh 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset ac_install_project_epoch.0:17"
harness verification/cbmc/verify_cel_boundaries.c proof_cel_arena_lists 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset femu_arena_init_bounded.0:17"
harness verification/cbmc/verify_cel_boundaries.c proof_cel_compile_inputs 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_cel_boundaries.c proof_cel_coverage_lifecycle 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset femu_arena_init_bounded.0:17,femu_cel_coverage_destroy.0:101 --no-sat-preprocessor --symex-cache-dereferences --max-field-sensitivity-array-size 8"
harness verification/cbmc/verify_cel_values.c proof_cel_constant_intern 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_cel_values.c proof_cel_constants 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_cel_values.c proof_cel_cycle_order 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 4"
harness verification/cbmc/verify_cel_values.c proof_cel_graph 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 4 --no-sat-preprocessor --symex-cache-dereferences --max-field-sensitivity-array-size 8"
harness verification/cbmc/verify_cel_values.c proof_cel_index_lifecycle 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_cel_values.c proof_cel_scalar_order 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_cel_values.c proof_cel_scope 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 4"
harness verification/cbmc/verify_cli_rtdb_regex_probe.c proof_cli_rtdb_regex_probe 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset strcmp.0:192"
harness verification/cbmc/verify_fs_admin_batch.c proof_fsadmin_batch_budget 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_batch.c proof_fsadmin_batch_join 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_catalog.c proof_fsadmin_catalog_id_reply 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_catalog.c proof_fsadmin_catalog_lookup 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_fields.c proof_fsadmin_fields_catalog 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_fields.c proof_fsadmin_fields_modes 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_fields.c proof_fsadmin_fields_order 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_fields.c proof_fsadmin_fields_ttl 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_operations.c proof_fsadmin_operations_truth 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_admin_operations.c proof_fsadmin_operations_visibility 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_grpc_write_digit.c proof_fs_grpc_write_digit 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_service_boundaries.c proof_fs_service_boundaries 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fs_service_json.c proof_fs_service_json 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fsadmin_grpc_wire.c proof_fsadmin_grpc_cursor 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fsadmin_grpc_wire.c proof_fsadmin_grpc_message 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_fsadmin_grpc_wire.c proof_fsadmin_grpc_overflow 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_gson_decisions.c proof_gson_copy 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 9"
harness verification/cbmc/verify_gson_decisions.c proof_gson_diagnostic 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 12"
harness verification/cbmc/verify_gson_decisions.c proof_gson_hex_pair 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_gson_decisions.c proof_gson_quoted 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 8"
harness verification/cbmc/verify_gson_decisions.c proof_gson_slots 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 3 --unwindset proof_gson_slots.0:12 --no-sat-preprocessor --symex-cache-dereferences --max-field-sensitivity-array-size 8"
harness verification/cbmc/verify_misc_json.c proof_misc_json_views 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_misc_report.c proof_misc_report_order 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_misc_session.c proof_misc_session_views 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_lookup.c proof_rtbdata_lookup 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_order.c proof_rtbdata_group_order 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_order.c proof_rtbdata_member_index 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_order.c proof_rtbdata_permutation 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_order.c proof_rtbdata_visit 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_path.c proof_rtbdata_write_path 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 4 --unwindset strlen.0:10,memcmp.0:10,femu_rtdb_path_segment_end.0:10,femu_rtdb_bytes_is.0:10 --no-sat-preprocessor --symex-cache-dereferences --max-field-sensitivity-array-size 8"
harness verification/cbmc/verify_rtbdata_record.c proof_rtbdata_projection_size 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtbdata_record.c proof_rtbdata_record 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset memcmp.0:65"
harness verification/cbmc/verify_rtbdata_scalar.c proof_rtbdata_scalar 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rest_fields.c proof_rtdb_rest_required_index 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 11"
harness verification/cbmc/verify_rtdb_rest_fields.c proof_rtdb_rest_response_fields 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 17"
harness verification/cbmc/verify_rtdb_rest_fields.c proof_rtdb_rest_server_value 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 17"
harness verification/cbmc/verify_rtdb_rest_listens.c proof_rtdb_rest_frame 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rest_listens.c proof_rtdb_rest_unlink 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rest_listens.c proof_rtdb_rest_visitors 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rest_literals.c proof_rtdb_rest_conditions 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 14 --unwindset strlen.0:128"
harness verification/cbmc/verify_rtdb_rest_literals.c proof_rtdb_rest_literals 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rest_orders.c proof_rtdb_rest_hearing 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rest_orders.c proof_rtdb_rest_names 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_equality.c proof_rtdb_rules_expression_equality 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_equality.c proof_rtdb_rules_json_equality 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_equality.c proof_rtdb_rules_projection 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_hooks.c proof_rtdb_rules_callbacks 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_hooks.c proof_rtdb_rules_counters 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_lexeme.c proof_rtdb_rules_array_growth 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_lexeme.c proof_rtdb_rules_failed_lexeme 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_lexeme.c proof_rtdb_rules_owned_block 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --memory-leak-check"
harness verification/cbmc/verify_rtdb_rules_lexeme.c proof_rtdb_rules_units_growth 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_search.c proof_rtdb_rules_search 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_rtdb_rules_store.c proof_rtdb_rules_store_lookup 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_service_adapters.c proof_service_object_limit 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_service_adapters.c proof_service_query_lookup 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_service_adapters.c proof_service_slice_copy 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
harness verification/cbmc/verify_storage_config_lists.c proof_storage_config_lists 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6 --unwindset strcmp.0:128"
harness verification/cbmc/verify_storage_config_lists.c proof_storage_config_segments 0 "$BOUNDED_CPP" "$BOUNDED_ARGS --unwind 6"
# femu-registry-end
}

# femu-registry-begin (option check only; kept out of the cache key, as it cannot change a result)
for arg in "$@"; do
  case "$arg" in
    --no-cache|--force|--list-registry|--list-inputs|--check-registry) ;;
    *) echo "Unknown option: $arg (supported: --no-cache, --force, --list-registry, --list-inputs, --check-registry)" >&2; exit 2 ;;
  esac
done
# femu-registry-end
if [ "${1:-}" = "--list-inputs" ]; then
  harness() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$INC_FLAGS $4" "$5"; }
  register_harnesses
  exit 0
fi
if [ "${1:-}" = "--list-registry" ]; then
  harness() { printf '%s\t%s\t%s\n' "$1" "$2" "$5"; }
  register_harnesses
  exit 0
fi
initialize_cbmc "$@"
register_harnesses
if [ -n "${FEMU_CBMC_ONLY:-}" ]; then
  old_ifs=$IFS
  IFS=,
  missing_only=""
  for want in $FEMU_CBMC_ONLY; do
    if [ -z "$want" ]; then
      continue
    fi
    case "$FEMU_CBMC_MATCHED" in
      *",$want,"*) ;;
      *) missing_only="${missing_only:+$missing_only, }$want" ;;
    esac
  done
  IFS=$old_ifs
  if [ -n "$missing_only" ]; then
    echo "[cbmc] ERROR: FEMU_CBMC_ONLY matched no registered harness for: $missing_only" >&2
    exit 1
  fi
  if [ "$FEMU_JOB_COUNT" -eq 0 ]; then
    echo "[cbmc] ERROR: FEMU_CBMC_ONLY='$FEMU_CBMC_ONLY' selected 0 harnesses" >&2
    exit 1
  fi
fi
femu_finish "All ${FEMU_JOB_COUNT} CBMC proofs succeeded (solver=${solver_id})"
if [ -s "$FEMU_SCRATCH/tmc-undecided" ]; then
  echo "[cbmc] tmc did not decide these; add them to $TMC_UNDECIDED to save its time limit: $(sort "$FEMU_SCRATCH/tmc-undecided" | tr '\n' ' ')" >&2
fi
# A selected or sharded run after an interrupted attempt leaves other stamps unproved, so it records nothing.
if { [ -n "${FEMU_CBMC_ONLY:-}" ] || [ "${FEMU_SHARD_COUNT:-1}" -gt 1 ]; } && [ "$CBMC_STATE" != 0 ]; then
  echo "[cbmc] partial proofs only: the cache stays marked as interrupted" >&2
elif [ -n "$CBMC_ENV_ID" ] && [ "$(cbmc_environment)" = "$CBMC_ENV_ID" ]; then
  python3 "$cache_helper" record "$CBMC_ENV_ID" "$CBMC_ATTEMPT" "$cbmc_run" ||
    echo "[cbmc] could not publish a reusable completion manifest" >&2
fi
