#!/bin/sh
# Cコードのミューテーションテスト（tmtc）を、速く回せる準備をしてから実行する。引数はそのままtmtc analyzeに渡す。
# 1. test/suites/*.suiteが全スイートを1回ずつ含むことを確かめる（tmtcはこの単位で到達したものだけを流す）。
# 2. 素のclangのオブジェクトを作っておく。tmtcがソースを書き換えて検証する変異は、このツリーのクローンで
#    scripts/tmt-build.shを呼ぶので、書き換えたファイルだけがコンパイルし直される。
# 使い方: sh scripts/run-mutation.sh [tmtc analyzeの引数...]
set -eu
cd "$(dirname "$0")/.."
make -j"${TMT_BUILD_JOBS:-8}" CC=/usr/bin/clang build/test_main build/femu_cli >/dev/null
sh scripts/check-test-suites.sh
exec "${TMTC_EXE:-tmtc}" analyze "$@"
