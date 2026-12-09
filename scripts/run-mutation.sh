#!/bin/sh
# Cコードのミューテーションテスト（tmtc）を、速く回せる準備をしてから実行する。引数はそのままtmtc analyzeに渡す。
# 1. test/suites/*.suiteが全スイートを1回ずつ含むことを確かめる（tmtcはこの単位で到達したものだけを流す）。
# 2. 素のclangのオブジェクトを作っておく。tmtcがソースを書き換えて検証する変異は、このツリーのクローンで
#    scripts/tmt-build.shを呼ぶので、書き換えたファイルだけがコンパイルし直される。
# 3. 使うtmtcが--sanitizer-build-cmdを持っていれば、生き残った変異をASan+UBSanのビルドでもう一度流す。
#    配列の1つ先を読むだけの変異は通常のビルドでは観測できず、ASanでだけ検出できる。
#    femu_config.cの全行で比べたとき（2026-12-09、522変異）、通常の判定は旧版と全件一致し、
#    ループの上限を1つ広げてテーブルの外を読む6件だけが検出に変わった。実時間は約1.2倍。
#    ASanの再判定を止めるときはFEMU_MUT_NO_SANITIZER=1。
# 使い方: sh scripts/run-mutation.sh [tmtc analyzeの引数...]
#         別のtmtcを使うときはTMTC_EXE=/path/to/tmtc。
set -eu
cd "$(dirname "$0")/.."
tmtc=${TMTC_EXE:-tmtc}
make -j"${TMT_BUILD_JOBS:-8}" CC=/usr/bin/clang build/test_main build/femu_cli >/dev/null
sh scripts/check-test-suites.sh
if [ "${FEMU_MUT_NO_SANITIZER:-0}" != 1 ] && "$tmtc" analyze --help 2>&1 | grep -q -- '--sanitizer-build-cmd'; then
  # ASanのオブジェクトもクローン元に作っておき、変異したファイルだけをコンパイルし直させる。
  make -j"${TMT_BUILD_JOBS:-8}" build/test_main_asan >/dev/null
  exec "$tmtc" analyze \
    --sanitizer-build-cmd "make -j${TMT_BUILD_JOBS:-8} build/test_main_asan build/femu_cli" \
    --sanitizer-test-cmd "ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 sh scripts/run-suites.sh ./build/test_main_asan" \
    "$@"
fi
exec "$tmtc" analyze "$@"
