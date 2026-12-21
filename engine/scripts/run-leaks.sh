#!/bin/sh
# Run the full test suite and check that no heap memory remains leaked at exit.
# macOS ASan lacks LSan, so use `leaks --atExit` on macOS and `detect_leaks=1` elsewhere.
# Usage: sh scripts/run-leaks.sh (called by `make test-leaks`)
set -eu

cd "$(dirname "$0")/.."
if command -v leaks >/dev/null 2>&1 && [ "$(uname -s)" = Darwin ]; then
  # Run each group concurrently under `leaks --atExit` (retains stacks so leak function names appear).
  exec sh scripts/run-suites.sh ./build/test_main --leaks
else
  ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 sh scripts/run-suites.sh ./build/test_main_asan
fi
