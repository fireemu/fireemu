#!/bin/sh
# tmtcのbuild_cmd。tmtcは2種類のビルドでこれを呼ぶ。
# - 基準ビルド（CC=.../tmt-cc）: 実行ごとに変異箇所の番号を埋め込むので、前回のオブジェクトは使えない。全部作り直す。
# - Source replay (CC=TMT_REAL_CC): reuse the ordinary objects copied from the original tree.
#   scripts/run-mutation.sh builds them with the same compiler before tmtc starts.
set -eu
jobs=${TMT_BUILD_JOBS:-8}
case "${CC:-cc}" in
  */tmt-cc | tmt-cc) exec make -B -j"$jobs" build/test_main build/femu_cli ;;
  *) exec make -j"$jobs" build/test_main build/femu_cli ;;
esac
