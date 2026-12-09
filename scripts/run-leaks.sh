#!/bin/sh
# テストスイート全体を実行し、終了時に解放されていないヒープ領域が無いことを確かめる。
# macOSのASanはリーク検出（LSan）を持たないので、macOSでは`leaks --atExit`を使い、
# それ以外ではASanビルドを`detect_leaks=1`で実行する。
# 使い方: sh scripts/run-leaks.sh（`make test-leaks`から呼ばれる）
set -eu

cd "$(dirname "$0")/.."
if command -v leaks >/dev/null 2>&1 && [ "$(uname -s)" = Darwin ]; then
  # グループごとに`leaks --atExit`の下で同時に流す（スタックを残すのでリーク箇所の関数名が出る）。
  exec sh scripts/run-suites.sh ./build/test_main --leaks
else
  ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 sh scripts/run-suites.sh ./build/test_main_asan
fi
