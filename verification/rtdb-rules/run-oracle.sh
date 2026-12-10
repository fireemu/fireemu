#!/bin/sh
# RTDBのRulesの差分オラクル（tools/diff-oracle/src/rtdb_rules.rs）だけを、このworktreeのソースで流す。
#
# tools/diff-oracle/Cargo.tomlは参照実装を相対パス（../../../firebase-emulator）で指すので、.claude/worktrees/の下の
# worktreeからはそのままビルドできない（scripts/run-diff-test.shはメインのチェックアウトのオラクルを使い、worktree側で
# オラクルのソースを変えていると止まる）。ここでは作業用ディレクトリにオラクルのソースを写し、隣に参照実装への
# シンボリックリンクを置いてビルドする。作業ツリーのbuild/は触らない（femu_cliは先に`make build/femu_cli`しておく）。
#
#   sh verification/rtdb-rules/run-oracle.sh <作業用ディレクトリ> [参照実装のチェックアウト]
#
# FEMU_ORACLE_MODE=diff でオラクルの全項目（make diff-testと同じ）を流す（既定はrtdb-rules）。
# FEMU_RTDB_RULES_SCALE（件数の倍率）、FEMU_RTDB_RULES_SEED（乱数の種）、FEMU_RTDB_RULES_TEXTS=1（拒否の文言ごとの件数）。
set -eu
cd "$(dirname "$0")/../.."
root=$(pwd)
work=${1:?作業用ディレクトリを指定する}
reference=${2:-$HOME/work/firebase-emulator}
test -d "$reference/crates" || { echo "run-oracle: 参照実装が無い: $reference" >&2; exit 1; }
test -x "$root/build/femu_cli" || { echo "run-oracle: build/femu_cliが無い（make build/femu_cli）" >&2; exit 1; }
mkdir -p "$work/tree/tools/diff-oracle"
rm -rf "$work/tree/tools/diff-oracle/src"
cp -R "$root/tools/diff-oracle/src" "$work/tree/tools/diff-oracle/src"
cp "$root/tools/diff-oracle/Cargo.toml" "$root/tools/diff-oracle/Cargo.lock" "$work/tree/tools/diff-oracle/"
ln -sfn "$reference" "$work/firebase-emulator"
CARGO_TARGET_DIR="$work/target" cargo run --release --manifest-path "$work/tree/tools/diff-oracle/Cargo.toml" -- "${FEMU_ORACLE_MODE:-rtdb-rules}" "$root/build/femu_cli"
