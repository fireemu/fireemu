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
trap 'rm -f "$run_dir/artifacts.jsonl" "$run_dir/oracle"; rmdir "$run_dir"' EXIT
cargo build --release --manifest-path "$manifest" --message-format=json-render-diagnostics > "$run_dir/artifacts.jsonl"
exe=$(python3 - "$run_dir/artifacts.jsonl" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as records:
    for record in map(json.loads, records):
        if record.get("target", {}).get("name") == "femu-diff-oracle" and record.get("executable"):
            print(record["executable"])
            break
    else:
        sys.exit("run-diff-test: Cargo did not report the differential oracle executable")
PYTHON
)
cp "$exe" "$run_dir/oracle"
"$run_dir/oracle" diff "$root/build/femu_cli"
