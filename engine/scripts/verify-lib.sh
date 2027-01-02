# Shared parallel job pool and content-addressed cache for verification scripts (POSIX sh; source to use).
#
# Usage:
#   . scripts/verify-lib.sh
#   femu_verify_init <layer> <cache_dir> "$@"   # parses --no-cache / --force / FEMU_VERIFY_NOCACHE=1
#   femu_schedule <label> <digest|-> <cmd> [args...]   # digest="-" disables caching
#   femu_finish "<success summary>"
# Setting FEMU_TRUSTED_STAMPS (one filename per line) restricts reuse to listed stamps.
#
# Success stamps live at <cache_dir>/<label>@<digest>.ok. Include tool versions, flags, and all input contents
# (e.g., preprocessed C) in digest. Only successes are cached; failures always rerun.

femu_sha256_stdin() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    openssl dgst -sha256 | awk '{print $NF}'
  fi
}

femu_detect_jobs() {
  if [ -n "${FEMU_VERIFY_JOBS:-}" ]; then
    echo "$FEMU_VERIFY_JOBS"
    return
  fi
  n=$(sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
  # On many-core hosts leave 2 cores for desktop and cap at 12 (each F* or CBMC job uses hundreds of MB to several GB).
  if [ "$n" -gt 8 ] 2>/dev/null; then
    n=$((n - 2))
    if [ "$n" -gt 12 ]; then
      n=12
    fi
  elif [ "$n" -lt 1 ] 2>/dev/null; then
    n=1
  fi
  echo "$n"
}

femu_verify_init() {
  FEMU_LAYER=$1
  FEMU_CACHE_DIR=$2
  shift 2
  FEMU_NO_CACHE=${FEMU_VERIFY_NOCACHE:-0}
  FEMU_REST_ARGS=""
  for arg in "$@"; do
    case "$arg" in
      --no-cache|--force) FEMU_NO_CACHE=1 ;;
      *) FEMU_REST_ARGS="${FEMU_REST_ARGS:+$FEMU_REST_ARGS }$arg" ;;
    esac
  done
  # femu-shard-begin
  # FEMU_VERIFY_SHARD=k/N selects registration positions k, k+N, ... (one-based).
  shard_spec=${FEMU_VERIFY_SHARD-1/1}
  FEMU_SHARD_INDEX=${shard_spec%%/*}
  FEMU_SHARD_COUNT=${shard_spec#*/}
  case "$FEMU_SHARD_INDEX/$FEMU_SHARD_COUNT" in
    /*|*/|0*|*/0*|*[!0-9/]*|*/*/*) FEMU_SHARD_INDEX= ;;
  esac
  if [ "$shard_spec" != "$FEMU_SHARD_INDEX/$FEMU_SHARD_COUNT" ] ||
     ! [ "$FEMU_SHARD_INDEX" -le "$FEMU_SHARD_COUNT" ] 2>/dev/null; then
    echo "FEMU_VERIFY_SHARD must be k/N with 1 <= k <= N" >&2
    exit 2
  fi
  FEMU_POSITION=0
  # femu-shard-end
  FEMU_JOBS=$(femu_detect_jobs)
  mkdir -p "$FEMU_CACHE_DIR"
  FEMU_SCRATCH=$(mktemp -d "${FEMU_CACHE_DIR}/run.XXXXXX")
  # Include the verification scripts themselves (caller and this library) in the cache key so logic/flag fixes
  # invalidate stale CACHED stamps. Exclude `# femu-registry-begin`..`# femu-registry-end` since each entry's key
  # already includes its own args and inputs (adding/removing an entry preserves other stamps).
  # femu-shard-begin
  # Selection changes only which proofs run. Preserve existing per-proof stamps.
  femu_library_id_input() {
    sed '/^  # femu-shard-begin$/,/^  # femu-shard-end$/d; s/femu_library_id_input;/cat scripts\/verify-lib.sh;/' scripts/verify-lib.sh
  }
  # femu-shard-end
  FEMU_SCRIPT_ID=$({ sed '/^# femu-registry-begin/,/^# femu-registry-end/d' "$0"; femu_library_id_input; } | femu_sha256_stdin)
  trap 'femu_cleanup' EXIT
  trap 'femu_cleanup; exit 130' INT
  trap 'femu_cleanup; exit 143' TERM
  FEMU_JOB_COUNT=0
  FEMU_PIDS=""
  FEMU_ACTIVE=0
  FEMU_T_START=$(date +%s)
}

# Terminate pid and all descendants (by PID, reaching cbmc/fstar/java inside job subshells).
femu_kill_tree() {
  for child in $(ps -ax -o pid=,ppid= | awk -v parent="$1" '$2 == parent { print $1 }'); do
    femu_kill_tree "$child"
  done
  kill -TERM "$1" 2>/dev/null || true
}

# Cleanup on exit/interrupt: stop all running jobs before removing the scratch directory.
femu_cleanup() {
  trap - EXIT INT TERM
  for pid in ${FEMU_PIDS:-}; do
    femu_kill_tree "$pid"
  done
  for pid in ${FEMU_PIDS:-}; do
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$FEMU_SCRATCH"
}

# One job running in a background subshell; writes results to numbered .log / .rc files.
femu_run_job() {
  idx=$1
  label=$2
  digest=$3
  shift 3
  num=$(printf '%03d' "$idx")
  logf="${FEMU_SCRATCH}/${num}.log"
  rcf="${FEMU_SCRATCH}/${num}.rc"
  stamp=""
  short_dig="nocache"
  if [ "$digest" != "-" ]; then
    digest=$(printf '%s\n%s\n' "$digest" "$FEMU_SCRIPT_ID" | femu_sha256_stdin)
    stamp="${FEMU_CACHE_DIR}/${label}@${digest}.ok"
    short_dig=$(printf '%.12s' "$digest")
  fi

  if [ -n "$stamp" ] && [ "$FEMU_NO_CACHE" = "0" ] && [ -f "$stamp" ] &&
    { [ -z "${FEMU_TRUSTED_STAMPS:-}" ] || grep -qxF "${stamp##*/}" "$FEMU_TRUSTED_STAMPS"; }; then
    printf '[%s %s] %-52s CACHED (%s)\n' "$FEMU_LAYER" "$num" "$label" "$short_dig" >"$logf"
    echo 0 >"$rcf"
    return 0
  fi

  t0=$(date +%s)
  # `if cmd` and `cmd && ...` disable set -e, swallowing mid-function failures.
  # Run inside a standalone subshell and read its exit code afterward.
  set +e
  (
    set -e
    "$@"
  ) >"${logf}.raw" 2>&1
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    dt=$(($(date +%s) - t0))
    summary=""
    if [ -n "${FEMU_SUMMARY_RE:-}" ]; then
      summary=$(grep -E "$FEMU_SUMMARY_RE" "${logf}.raw" | tail -n 1 || true)
    fi
    if [ -n "$stamp" ]; then
      rm -f "${FEMU_CACHE_DIR}/${label}@"*.ok
      printf '%s\n' "${summary:-ok}" >"$stamp"
    fi
    printf '[%s %s] %-52s OK (%ss) %s\n' "$FEMU_LAYER" "$num" "$label" "$dt" "$summary" >"$logf"
    rm -f "${logf}.raw"
    echo 0 >"$rcf"
  else
    {
      printf '[%s %s] %-52s FAILED (exit=%d)\n' "$FEMU_LAYER" "$num" "$label" "$rc"
      cat "${logf}.raw"
    } >"$logf"
    rm -f "${logf}.raw"
    echo "$rc" >"$rcf"
  fi
}

# Wait until any running job finishes and frees a slot.
# POSIX sh has no `wait -n`, so poll PID liveness with kill -0 at a short interval.
femu_wait_any() {
  while :; do
    remaining=""
    reaped=0
    for pid in $FEMU_PIDS; do
      if [ "$reaped" = "0" ] && ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" || true
        reaped=1
      else
        remaining="${remaining:+$remaining }$pid"
      fi
    done
    if [ "$reaped" = "1" ]; then
      FEMU_PIDS=$remaining
      FEMU_ACTIVE=$((FEMU_ACTIVE - 1))
      return 0
    fi
    sleep 0.1
  done
}

femu_schedule() {
  # femu-shard-begin
  FEMU_POSITION=$((FEMU_POSITION + 1))
  if [ "$(((FEMU_POSITION - 1) % FEMU_SHARD_COUNT + 1))" -ne "$FEMU_SHARD_INDEX" ]; then
    return 0
  fi
  # femu-shard-end
  FEMU_JOB_COUNT=$((FEMU_JOB_COUNT + 1))
  while [ "$FEMU_ACTIVE" -ge "$FEMU_JOBS" ]; do
    femu_wait_any
  done
  femu_run_job "$FEMU_JOB_COUNT" "$@" &
  FEMU_PIDS="${FEMU_PIDS:+$FEMU_PIDS }$!"
  FEMU_ACTIVE=$((FEMU_ACTIVE + 1))
}

# Wait for all jobs and print logs in order. Exit non-zero if any failed or lacks a result file.
femu_finish() {
  while [ "$FEMU_ACTIVE" -gt 0 ]; do
    femu_wait_any
  done
  failed=0
  i=1
  while [ "$i" -le "$FEMU_JOB_COUNT" ]; do
    num=$(printf '%03d' "$i")
    if [ -f "${FEMU_SCRATCH}/${num}.log" ]; then
      cat "${FEMU_SCRATCH}/${num}.log"
    fi
    if [ ! -f "${FEMU_SCRATCH}/${num}.rc" ] || [ "$(cat "${FEMU_SCRATCH}/${num}.rc")" != "0" ]; then
      echo "[$FEMU_LAYER $num] no successful result recorded" >&2
      failed=1
    fi
    i=$((i + 1))
  done
  if [ "$failed" != "0" ]; then
    echo "[$FEMU_LAYER] verification FAILED." >&2
    exit 1
  fi
  if [ "$FEMU_JOB_COUNT" -eq 0 ]; then
    echo "[$FEMU_LAYER] ERROR: shard $FEMU_SHARD_INDEX/$FEMU_SHARD_COUNT selected 0 of $FEMU_POSITION jobs" >&2
    exit 1
  fi
  # femu-shard-begin
  # Callers may report totals for the entire registry, including skipped jobs.
  if [ "$FEMU_SHARD_COUNT" -gt 1 ]; then
    set -- "[$FEMU_LAYER] shard $FEMU_SHARD_INDEX/$FEMU_SHARD_COUNT verified $FEMU_JOB_COUNT of $FEMU_POSITION jobs"
  fi
  # femu-shard-end
  echo "$1 (jobs=${FEMU_JOBS}, $(($(date +%s) - FEMU_T_START))s)"
}
