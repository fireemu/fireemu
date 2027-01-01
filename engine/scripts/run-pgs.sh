#!/bin/sh
# Run directly or via make test-pgs. Make supplies the same flags as test-asan.
set -eu
cd "$(dirname "$0")/.."
case ${1:-} in
  '') exec make test-pgs ;;
  build)
    root=${PGS_ROOT:-"$HOME/work/proof-guided-sanitizer"}
    for tool in pgs-cc pgs-verify; do
      if [ ! -x "$root/bin/$tool" ]; then
        echo "test-pgs: missing executable $root/bin/$tool (set PGS_ROOT)" >&2
        exit 1
      fi
    done
    mkdir -p build/pgs
    if [ "$(uname)" = Darwin ]; then
      export SDKROOT="$(xcrun --show-sdk-path)"
      for dir in /opt/homebrew/opt/llvm@22/bin /opt/homebrew/opt/llvm/bin; do
        if [ -x "$dir/clang" ]; then
          : "${PGS_CLANG:=$dir/clang}"
          break
        fi
      done
    fi
    export PGS_CLANG=${PGS_CLANG:-clang}
    exec make --no-print-directory -j"$2" pgs-build SAN_CC="$PGS_CLANG${SDKROOT:+ -isysroot $SDKROOT}" SAN_OBJ_ROOT=build/pgs/obj ;;
  compile)
    shift
    root=$PGS_ROOT
    export PYTHONDONTWRITEBYTECODE=1
    src=native/base/femu_arena.c
    # PGS snapshots omit -fsanitize during preprocessing. Preserve both the
    # arena layout and the poison/unpoison macros from asan_interface.h.
    set -- -DFEMU_ARENA_ASAN=1 -DASAN_DEFINE_REGION_MACROS= "$@"
    "$root/bin/pgs-verify" -v --cache-dir build/pgs-cache --verify-headers=native/base \
      -o build/pgs.cert.json "$src" -- "$@"
    "$root/bin/pgs-cc" --pgs-cert=build/pgs.cert.json --pgs-stats=build/pgs.stats.json \
      "$@" -c "$src" -o build/femu_arena_pgs.o
    nm -u build/femu_arena_pgs.o >build/pgs.symbols
    for symbol in __asan_poison_memory_region __asan_unpoison_memory_region; do
      grep -q "$symbol" build/pgs.symbols || { echo "test-pgs: missing $symbol" >&2; exit 1; }
    done
    exit 0 ;;
  compare) ;;
  *) exit 2 ;;
esac

export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1
export FEMU_TEST_SUITE_FILE=build/pgs.suite
unset FEMU_TEST_LIST_SUITES
{
  echo test_cov_fn100_misc_core
  echo test_arena_lifecycle_and_checkpoints
  cat test/suites/11-arena-asan.suite
} >"$FEMU_TEST_SUITE_FILE"
python3 - <<'PY'
import json
import statistics
import subprocess
import time

with open("build/pgs.stats.json") as f:
    stats = json.load(f)
print("PGS arena:", json.dumps(stats), flush=True)
if not stats["complete"] or not stats["asan_elided_functions"]:
    raise SystemExit("test-pgs: incomplete stats or no ASan elision")

times = {"asan": [], "pgs": []}
for i in range(4):
    for name in list(times)[::1 if i % 2 == 0 else -1]:
        start = time.monotonic()
        binary = "build/pgs/test_main_asan" if name == "asan" else "build/test_main_pgs"
        subprocess.run([binary], check=True)
        times[name].append(time.monotonic() - start)
for name, samples in times.items():
    print(f"{name} wall seconds: {samples}, median {statistics.median(samples):.4f}")
PY
