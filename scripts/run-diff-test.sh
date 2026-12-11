#!/bin/sh
# Rust参照実装（~/work/firebase-emulator）のコアと、このツリーのbuild/femu_cliを突き合わせる差分テスト。
# tools/diff-oracle/Cargo.tomlは参照実装を相対パス（../../../firebase-emulator）で指すので、
# .claude/worktrees/の下のworktreeからは見つからない。その場合はメインのチェックアウトのオラクル
# （ビルド済みのtarget/も）を使う。worktree側でオラクルのソースを変えているときは取り違えないよう止める。
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
manifest="$root/tools/diff-oracle/Cargo.toml"

if [ ! -d "$root/../firebase-emulator/crates" ]; then
  main_root=$(cd "$(git rev-parse --git-common-dir)/.." && pwd)
  if [ "$main_root" != "$root" ] && [ -d "$main_root/../firebase-emulator/crates" ]; then
    if ! diff -rq -x target "$root/tools/diff-oracle" "$main_root/tools/diff-oracle" >/dev/null; then
      echo "run-diff-test: このworktreeのtools/diff-oracleがメインのチェックアウトと違う。メインに取り込んでから実行すること。" >&2
      diff -rq -x target "$root/tools/diff-oracle" "$main_root/tools/diff-oracle" >&2 || true
      exit 1
    fi
    manifest="$main_root/tools/diff-oracle/Cargo.toml"
    echo "[diff-oracle] worktreeなので、メインのチェックアウトのオラクルを使う: $manifest"
  fi
fi

FEMU_RTDB_RULES_CACHE_DIR=${FEMU_RTDB_RULES_CACHE_DIR-"$root/build/rtdb-rules-reference"}
export FEMU_RTDB_RULES_CACHE_DIR
# Run a private copy so a concurrent Cargo build cannot replace the executable whose digest the oracle checks.
run_dir=$(mktemp -d "$root/build/diff-oracle-run.XXXXXXXX")
trap 'rm -f "$run_dir/oracle"; rmdir "$run_dir"' EXIT
python3 - "$manifest" "$run_dir/oracle" <<'PYTHON'
import fcntl
import json
from pathlib import Path
import shutil
import subprocess
import sys

manifest = Path(sys.argv[1])
target = manifest.parent / "target" / "differential-launcher"
target.mkdir(parents=True, exist_ok=True)
# Keep the target separate from other Cargo commands and serialize build/copy in this namespace.
with (target / "launcher.lock").open("a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    command = ["cargo", "build", "--release", "--manifest-path", str(manifest),
               "--target-dir", str(target), "--message-format=json-render-diagnostics"]
    executable = None
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as cargo:
        for line in cargo.stdout:
            record = json.loads(line)
            if record.get("target", {}).get("name") == "femu-diff-oracle" and record.get("executable"):
                executable = record["executable"]
        if cargo.wait() != 0:
            sys.exit(cargo.returncode)
    if executable is None:
        sys.exit("run-diff-test: Cargo did not report the differential oracle executable")
    shutil.copy2(executable, sys.argv[2])
PYTHON
"$run_dir/oracle" diff "$root/build/femu_cli"
