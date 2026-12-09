#!/bin/sh
# tmtcのbuild_cmd。tmtcは2種類のビルドでこれを呼ぶ。
# - 基準ビルド（CC=.../tmt-cc）: 実行ごとに変異箇所の番号を埋め込むので、前回のオブジェクトは使えない。全部作り直す。
# - ソースを書き換えて検証するビルド（CC=/usr/bin/clang、作業コピーはこのツリーのAPFSクローン）:
#   クローンに残っているbuild/obj/clangを使い、書き換えたファイルだけをコンパイルし直す。
#   scripts/run-mutation.shがtmtcの前に`make CC=/usr/bin/clang`でそのオブジェクトを作っておく。
set -eu
jobs=${TMT_BUILD_JOBS:-8}
case "${CC:-cc}" in
  */tmt-cc | tmt-cc) exec make -B -j"$jobs" build/test_main build/femu_cli ;;
  *) exec make -j"$jobs" build/test_main build/femu_cli ;;
esac
