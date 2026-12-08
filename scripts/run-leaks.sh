#!/bin/sh
# テストスイート全体を実行し、終了時に解放されていないヒープ領域が無いことを確かめる。
# macOSのASanはリーク検出（LSan）を持たないので、macOSでは`leaks --atExit`を使い、
# それ以外ではASanビルドを`detect_leaks=1`で実行する。
# 使い方: sh scripts/run-leaks.sh（`make test-leaks`から呼ばれる）
set -eu

cd "$(dirname "$0")/.."
log="${TMPDIR:-/tmp}/femu-leaks.$$.log"
trap 'rm -f "$log"' EXIT

if command -v leaks >/dev/null 2>&1 && [ "$(uname -s)" = Darwin ]; then
  # スタックを残すとリーク箇所の関数名が出る。テスト自体の失敗も検出できるよう、出力全体を確かめる。
  status=0
  MallocStackLogging=1 leaks --atExit -- ./build/test_main >"$log" 2>&1 || status=$?
  if ! grep -q "All unit, live loopback E2E" "$log"; then
    tail -n 40 "$log"
    echo "run-leaks: テストスイートが完走しなかった（終了コード${status}）" >&2
    exit 1
  fi
  if grep -qE "^Process [0-9]+: 0 leaks for 0 total leaked bytes" "$log"; then
    echo "run-leaks: リークなし（leaks --atExit）"
    exit 0
  fi
  grep -E "leaks for|ROOT LEAK|STACK OF" "$log" | head -n 60
  echo "run-leaks: リークがある" >&2
  exit 1
else
  ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 ./build/test_main_asan
fi
