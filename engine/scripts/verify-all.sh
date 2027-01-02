#!/bin/sh
# Run all verification layers in parallel and print a summary in layer order.
#
#   sh scripts/verify-all.sh                cached (formal + unit + sanitizer + fuzz-replay + diff-test)
#   sh scripts/verify-all.sh --no-cache     rerun everything (before release or after toolchain updates)
#   sh scripts/verify-all.sh --conformance  also run external conformance checks (plus conformance-reference if ref binary set)
#   sh scripts/verify-all.sh --all          also run slow VM/full-product E2E conformance checks (conformance-slow)
#   sh scripts/verify-all.sh --milestone    full pre-merge verification: replaces diff-test with full conformance report
#                                           (including diff-test and public REST) plus Linux GCC build. Each test runs once.
#                                           Requires FEMU_BASELINE_CLI.
#
# Formal layers (PICT / TLA+ / SMT / F* / PAL / CBMC) are independent and run concurrently.
# The default build order is serial. An up-to-date CLI can also serve the differential oracle while sanitizer checks run.
set -u
cd "$(dirname "$0")/.." || exit 1

if [ -n "${FEMU_TLA_SHARD:-}" ]; then
  echo "verify-all requires all TLA+ models. Unset FEMU_TLA_SHARD." >&2
  exit 1
fi

if [ -n "${FEMU_CBMC_ONLY:-}" ]; then
  echo "verify-all requires the entire CBMC registry. Unset FEMU_CBMC_ONLY." >&2
  exit 1
fi

if [ -n "${FEMU_VERIFY_SHARD:-}" ]; then
  echo "verify-all requires every formal verification shard. Unset FEMU_VERIFY_SHARD." >&2
  exit 1
fi

pass_args=""
with_conformance=${FEMU_VERIFY_CONFORMANCE:-0}
with_slow=${FEMU_VERIFY_SLOW:-0}
milestone=0
for arg in "$@"; do
  case "$arg" in
    --no-cache|--force) pass_args="--no-cache" ;;
    --conformance) with_conformance=1 ;;
    --all) with_conformance=1; with_slow=1 ;;
    --milestone) milestone=1 ;;
    *)
      echo "Unknown option: $arg (supported: --no-cache, --conformance, --all, --milestone)" >&2
      exit 1
      ;;
  esac
done

if [ "$milestone" = 1 ]; then
  if [ "$with_conformance" = 1 ]; then
    echo "--milestone already covers --conformance and --all." >&2
    exit 1
  fi
  if [ ! -x "${FEMU_BASELINE_CLI:-}" ]; then
    echo "--milestone needs FEMU_BASELINE_CLI." >&2
    exit 1
  fi
  FEMU_PICT_CACHE=${FEMU_PICT_CACHE:-1}
  export FEMU_PICT_CACHE
fi

mkdir -p build
logs=$(mktemp -d build/verify-all.XXXXXX)
pids=""

kill_tree() {
  for child in $(ps -ax -o pid=,ppid= | awk -v parent="$1" '$2 == parent { print $1 }'); do
    kill_tree "$child"
  done
  kill -TERM "$1" 2>/dev/null || true
}

# On exit/interrupt, stop all running layers and their child verification processes.
cleanup() {
  trap - EXIT INT TERM
  for pid in $pids; do
    kill_tree "$pid"
  done
  rm -rf "$logs"
}
trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
t_start=$(date +%s)

run_layer() {
  name=$1
  shift
  t0=$(date +%s)
  if "$@" >"$logs/$name.log" 2>&1; then
    echo "ok $(($(date +%s) - t0))" >"$logs/$name.status"
  else
    echo "FAILED $(($(date +%s) - t0))" >"$logs/$name.status"
  fi
}

can_overlap_diff() {
  [ "${FEMU_VERIFY_OVERLAP_DIFF:-0}" = 1 ] || return 1
  # Golden regeneration writes fixtures that are read by the suite processes.
  [ -z "${FEMU_RTDB_GOLDEN_OUT+x}${FEMU_RTDB_QUERY_GOLDEN_OUT+x}${FEMU_RTDB_JSON_GOLDEN_OUT+x}${FEMU_RTDB_REGEX_GOLDEN_OUT+x}" ] || return 1
  # Share the CLI for reading only when make confirms it has nothing to rebuild.
  make -q build/femu_cli
}

run_make_chain() {
  run_layer test make test
  grep -q '^ok ' "$logs/test.status" || return 0

  diff_pid=""
  if [ "$milestone" = 0 ] && can_overlap_diff; then
    run_layer diff-test make diff-test &
    diff_pid=$!
  fi
  for target in test-asan test-leaks fuzz-replay; do
    run_layer "$target" make "$target"
    grep -q '^ok ' "$logs/$target.status" || break
  done
  if [ -n "$diff_pid" ]; then
    # Always join the oracle, including when a sanitizer check failed.
    wait "$diff_pid"
  elif [ "$milestone" = 1 ] && grep -q '^ok ' "$logs/$target.status"; then
    run_layer linux-gcc make verify-linux-gcc &
    linux_pid=$!
    run_layer report sh scripts/with-port-lock.sh sh scripts/run-full-report.sh
    wait "$linux_pid"
  elif grep -q '^ok ' "$logs/$target.status"; then
    run_layer diff-test make diff-test
  fi
  if [ "$with_conformance" = 1 ] && [ -f "$logs/diff-test.status" ] && grep -q '^ok ' "$logs/diff-test.status"; then
    run_layer conformance make conformance
    if [ -n "${FEMU_BASELINE_CLI:-}" ] && [ -x "${FEMU_BASELINE_CLI:-}" ] && grep -q '^ok ' "$logs/conformance.status"; then
      run_layer conformance-reference make conformance-reference
    fi
    if [ "$with_slow" = 1 ] && grep -q '^ok ' "$logs/conformance.status"; then
      if [ ! -f "$logs/conformance-reference.status" ] || grep -q '^ok ' "$logs/conformance-reference.status"; then
        run_layer conformance-slow make conformance-slow
      fi
    fi
  fi
}

# Keep per-layer concurrency modest since multiple layers run simultaneously.
FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-6}
export FEMU_VERIFY_JOBS

# shellcheck disable=SC2086
run_layer verify-pict sh scripts/verify-pict.sh $pass_args &
pids="$pids $!"
for layer in tla smt fstar pal cbmc; do
  # shellcheck disable=SC2086
  run_layer "verify-$layer" sh "scripts/verify-$layer.sh" $pass_args &
  pids="$pids $!"
done
# The program tests use private temporary directories and only read the checked-in inputs.
run_layer test-cbmc-program make test-cbmc-program &
pids="$pids $!"
run_make_chain &
pids="$pids $!"
for pid in $pids; do
  wait "$pid" || true
done
pids=""

last_layers="diff-test"
if [ "$milestone" = 1 ]; then last_layers="report linux-gcc"; fi
extra_layers=""
if [ "$with_conformance" = 1 ]; then
  extra_layers="conformance"
  if [ -n "${FEMU_BASELINE_CLI:-}" ] && [ -x "${FEMU_BASELINE_CLI:-}" ]; then
    extra_layers="$extra_layers conformance-reference"
  fi
  if [ "$with_slow" = 1 ]; then
    extra_layers="$extra_layers conformance-slow"
  fi
fi

failed=0
for name in verify-pict verify-tla verify-smt verify-fstar verify-pal verify-cbmc test-cbmc-program test test-asan test-leaks fuzz-replay $last_layers $extra_layers; do
  if [ ! -f "$logs/$name.status" ]; then
    printf '%-14s SKIPPED (an earlier build step failed)\n' "$name"
    failed=1
    continue
  fi
  read -r status secs <"$logs/$name.status"
  if [ "$status" = "ok" ]; then
    printf '%-14s ok (%ss)  %s\n' "$name" "$secs" "$(tail -n 1 "$logs/$name.log")"
  else
    printf '%-14s FAILED (%ss)\n' "$name" "$secs"
    cat "$logs/$name.log"
    failed=1
  fi
done

if [ "$failed" != "0" ]; then
  echo "verify-all FAILED ($(($(date +%s) - t_start))s)." >&2
  exit 1
fi
echo "verify-all: every layer passed ($(($(date +%s) - t_start))s)."
