#!/bin/sh
# Build and run fuzz harnesses (test/fuzz/fuzz_targets.c).
#
#   sh scripts/run-fuzz.sh replay                 replay committed corpora under ASan+UBSan (seconds; part of verify-all)
#   sh scripts/run-fuzz.sh fuzz [seconds] [tgt]   explore each target with libFuzzer for N seconds (default 60)
#
# replay uses only system clang. fuzz requires clang with the libFuzzer runtime (absent in Apple clang); searches
# FEMU_FUZZ_CC then Homebrew llvm. Expanded corpora go to build/fuzz/corpus/<target> and crashes to build/fuzz/artifacts/<target>.
# After fixing a crash, add the crashing input to test/fuzz/corpus/<target>/ as a regression seed.
set -eu
cd "$(dirname "$0")/.."

mode=${1:-replay}
TARGETS="json http1 h2_grpc grpc_dispatch re2 cel functions ws"
TARGETS="$TARGETS pubsub"
TARGETS="$TARGETS ps_pb"
TARGETS="$TARGETS pwhash"
TARGETS="$TARGETS rtdb_regex"
TARGETS="$TARGETS ps_registry"
TARGETS="$TARGETS ps_delivery"
TARGETS="$TARGETS rtdb_json"
TARGETS="$TARGETS ps_net"
TARGETS="$TARGETS rtdb_rest"
TARGETS="$TARGETS ui_path"
TARGETS="$TARGETS rtdb_rules"
TARGETS="$TARGETS rtdb_rules_eval"
TARGETS="$TARGETS fs_webchannel"
TARGETS="$TARGETS toml"
TARGETS="$TARGETS h2_conn"
TARGETS="$TARGETS fs_json_syntax rest_json"
# Read expanded Makefile variables (make -pn prints unexpanded `$(ICU_CFLAGS)`).
make_value() {
  printf 'femu-print-value:\n\t@printf "%%s\\n" "$(%s)"\n' "$1" | make --no-print-directory -s -f Makefile -f - femu-print-value
}
CPPFLAGS=$(make_value CPPFLAGS)
LIB_SRCS=$(make_value LIB_SRCS)
LDLIBS="$(make_value LDFLAGS) $(make_value LDLIBS)"
SAN_FLAGS="-std=c11 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all"
out=build/fuzz
mkdir -p "$out"

upper() { echo "$1" | tr 'a-z' 'A-Z'; }

case "$mode" in
  replay)
    # Binaries are built by `make fuzz-replay-bins` (compiles the library once with ASan, then each harness).
    make --no-print-directory -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)" fuzz-replay-bins >"$out/replay-build.log" 2>&1 || {
      cat "$out/replay-build.log" >&2
      exit 1
    }
    pids=""
    for t in $TARGETS; do
      (
        find "test/fuzz/corpus/$t" -type f -print0 | LC_ALL=C sort -z | \
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
          xargs -0 "$out/replay_$t"
      ) >"$out/replay_$t.log" 2>&1 &
      pids="$pids $!"
    done
    failed=0
    set -- $TARGETS
    for pid in $pids; do
      t=$1
      shift
      if wait "$pid"; then
        echo "[fuzz-replay] $t: $(tail -n 1 "$out/replay_$t.log")"
      else
        echo "[fuzz-replay] $t: FAILED" >&2
        cat "$out/replay_$t.log" >&2
        failed=1
      fi
    done
    [ "$failed" = "0" ] || exit 1
    echo "All fuzz corpora replayed clean under ASan+UBSan."
    ;;
  fuzz)
    secs=${2:-60}
    only=${3:-}
    fcc=${FEMU_FUZZ_CC:-}
    # Homebrew clang may pin an old SDK via --sysroot in its config file; override with Xcode SDK on macOS.
    sysroot_flags=""
    if command -v xcrun >/dev/null 2>&1; then
      sdk=$(xcrun --show-sdk-path 2>/dev/null | tail -n 1)
      if [ -d "$sdk" ]; then
        sysroot_flags="--sysroot=$sdk -isysroot $sdk -Wno-missing-sysroot"
      fi
    fi
    if [ -z "$fcc" ]; then
      printf '%s\n' 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }' > "$out/.probe.c"
      for cand in "${FEMU_TF_CC:-$HOME/work/targeted-fuzzing/bin/tf-cc}" \
                  /opt/homebrew/opt/llvm/bin/clang /opt/homebrew/opt/llvm@*/bin/clang /usr/local/opt/llvm/bin/clang \
                  "$(command -v clang 2>/dev/null || true)"; do
        if [ -n "$cand" ] && [ -x "$cand" ] && \
           "$cand" $sysroot_flags -fsanitize=fuzzer "$out/.probe.c" -o "$out/.probe" 2>/dev/null; then
          fcc=$cand
          break
        fi
      done
      rm -f "$out/.probe" "$out/.probe.c"
    fi
    if [ -z "$fcc" ]; then
      echo "No clang with the libFuzzer runtime found (brew install llvm, or set FEMU_FUZZ_CC)." >&2
      exit 1
    fi
    echo "[fuzz] compiler: $fcc"
    # On Linux the UBSan check of 128-bit multiplications needs compiler-rt (see SAN_LDLIBS in the Makefile).
    if [ "$(uname -s)" = Linux ]; then
      LDLIBS="$LDLIBS --rtlib=compiler-rt --unwindlib=libgcc"
    fi
    failed=0
    for t in $TARGETS; do
      if [ -n "$only" ] && [ "$only" != "$t" ]; then continue; fi
      mkdir -p "$out/corpus/$t" "$out/artifacts/$t"
      # shellcheck disable=SC2086
      if ! "$fcc" $sysroot_flags $SAN_FLAGS -fsanitize=fuzzer "-DFEMU_FUZZ_TARGET_$(upper "$t")" $CPPFLAGS $LIB_SRCS \
        test/fuzz/fuzz_targets.c $LDLIBS -o "$out/fuzz_$t"; then
        echo "[fuzz] $t: BUILD FAILED" >&2
        failed=1
        continue
      fi
      echo "[fuzz] $t: ${secs}s ..."
      # New inputs are written to the first dir (build); the committed corpus is read-only seeds.
      if ASAN_OPTIONS=detect_leaks=0 "$out/fuzz_$t" -max_total_time="$secs" -timeout=10 -rss_limit_mb=4096 \
           -max_len=4096 -print_final_stats=1 -artifact_prefix="$out/artifacts/$t/" \
           "$out/corpus/$t" "test/fuzz/corpus/$t" >"$out/fuzz_$t.log" 2>&1; then
        echo "[fuzz] $t: OK ($(grep -E 'stat::number_of_executed_units' "$out/fuzz_$t.log" | awk '{print $2}') execs, $(find "$out/corpus/$t" -type f | wc -l | tr -d ' ') new corpus files)"
      else
        echo "[fuzz] $t: CRASH/FAIL — see $out/fuzz_$t.log and $out/artifacts/$t/" >&2
        tail -n 40 "$out/fuzz_$t.log" >&2
        failed=1
      fi
    done
    [ "$failed" = "0" ] || exit 1
    echo "Fuzzing finished without findings."
    ;;
  *)
    echo "usage: $0 replay | fuzz [seconds] [target]" >&2
    exit 1
    ;;
esac
