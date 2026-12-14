#!/bin/sh
# ファズハーネス（test/fuzz/fuzz_targets.c）のビルドと実行。
#
#   sh scripts/run-fuzz.sh replay            コミット済みコーパスをASan+UBSan付きで再生する（数秒。verify-allに含まれる）
#   sh scripts/run-fuzz.sh fuzz [秒] [対象]   libFuzzerで各ターゲットを指定秒数（既定60）探索する
#
# replayはシステムのclangだけで動く。fuzzはlibFuzzerランタイムを持つclangが必要で
# （Apple clangには無い）、FEMU_FUZZ_CC か Homebrewの llvm から探す。
# 探索で増えたコーパスは build/fuzz/corpus/<対象>、クラッシュ入力は build/fuzz/artifacts/<対象> に出る。
# クラッシュを直したら、その入力を test/fuzz/corpus/<対象>/ に回帰シードとして追加すること。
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
# Makefileの変数を展開済みの値で読む（make -pnは展開前の`$(ICU_CFLAGS)`をそのまま出す）。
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
    # バイナリは`make fuzz-replay-bins`が作る（ライブラリを1回だけASan付きでコンパイルし、各対象はハーネスだけ）。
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
    # Homebrewのclangは設定ファイルで古いSDKを --sysroot に固定していることがあるので、
    # macOSではXcodeのSDKを明示して上書きする。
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
      # 先頭のディレクトリ（build側）に新しい入力が書かれ、コミット済みコーパスは読み取り専用のシードになる。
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
