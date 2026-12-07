#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

tla_bin=${TLA2TOOLS_EXE:-$(command -v tla2tools 2>/dev/null || echo "$HOME/.local/bin/tla2tools")}
if [ ! -x "$tla_bin" ]; then
  echo "tla2tools not found" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

run_tlc_deadlock_checked() {
  name=$1
  spec=$2
  cfg=$3
  echo "[tla] $name ..."
  "$tla_bin" -workers auto -metadir "$tmp/$name" \
    -config "verification/tla/$cfg" "verification/tla/$spec"
  echo "[tla] $name ... OK"
}

run_tlc_deadlock_checked "ArenaCheckpointWorld" "ArenaCheckpointWorld.tla" "ArenaCheckpointWorld.cfg"
run_tlc_deadlock_checked "CowSnapshotStore" "CowSnapshotStore.tla" "CowSnapshotStore.cfg"
run_tlc_deadlock_checked "VirtualClockTimers" "VirtualClockTimers.tla" "VirtualClockTimers.cfg"
run_tlc_deadlock_checked "H2StreamMux" "H2StreamMux.tla" "H2StreamMux.cfg"
run_tlc_deadlock_checked "CelRulesLifecycle" "CelRulesLifecycle.tla" "CelRulesLifecycle.cfg"
run_tlc_deadlock_checked "FirestoreTxListen" "FirestoreTxListen.tla" "FirestoreTxListen.cfg"
run_tlc_deadlock_checked "ResumableUploadOob" "ResumableUploadOob.tla" "ResumableUploadOob.cfg"
