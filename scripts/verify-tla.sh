#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. scripts/verify-lib.sh

tla_bin=${TLA2TOOLS_EXE:-$(command -v tla2tools 2>/dev/null || echo "$HOME/.local/bin/tla2tools")}
if [ ! -x "$tla_bin" ]; then
  echo "tla2tools not found" >&2
  exit 1
fi

femu_verify_init tla build/tla-cache "$@"

# ラッパースクリプトの内容と、既定の場所にあるjarの内容をツール識別子にする。
tla_jar=${TLA2TOOLS_JAR:-"$HOME/.agents/tools/issue-mece-agent/jars/tla2tools.jar"}
TLA_ID=$({ cat "$tla_bin"; if [ -f "$tla_jar" ]; then cat "$tla_jar"; fi; } | femu_sha256_stdin)
# モデルを並列に走らせるので軽いモデルのワーカー数は抑え、状態数が桁違いに多いモデルだけ全コアを使う。
TLC_WORKERS_LIGHT=${FEMU_TLC_WORKERS:-2}
TLC_WORKERS_HEAVY=${FEMU_TLC_WORKERS_HEAVY:-auto}

run_tlc() {
  name=$1
  workers=$2
  out=$("$tla_bin" -workers "$workers" -metadir "$FEMU_SCRATCH/meta-$name" \
    -config "verification/tla/$name.cfg" "verification/tla/$name.tla" 2>&1) || {
    printf '%s\n' "$out"
    return 1
  }
  if ! printf '%s\n' "$out" | grep -q 'Model checking completed. No error has been found.'; then
    printf '%s\n' "$out"
    return 1
  fi
  printf '%s\n' "$out" | grep -E 'states generated, .* distinct states found' | tail -n 1 | sed 's/^/tla-summary: /'
}

schedule_tlc() {
  name=$1
  workers=$2
  digest=$({ printf 'tla=%s\n' "$TLA_ID"
             cat "verification/tla/$name.tla" "verification/tla/$name.cfg"; } | femu_sha256_stdin)
  femu_schedule "$name" "$digest" run_tlc "$name" "$workers"
}

FEMU_SUMMARY_RE='^tla-summary:'
schedule_tlc ResumableUploadOob "$TLC_WORKERS_HEAVY"
for name in ArenaCheckpointWorld CowSnapshotStore VirtualClockTimers H2StreamMux CelRulesLifecycle \
            FirestoreTxListen FunctionsOutboxLifecycle BlockingAuthRevalidation RunnerSecretEnvQueue \
            BlockingAuthNewAccount; do
  schedule_tlc "$name" "$TLC_WORKERS_LIGHT"
done

femu_finish "All TLA+ models checked (no invariant violation, no deadlock)"
