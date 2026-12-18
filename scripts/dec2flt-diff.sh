#!/bin/sh
# femu_parse_f64 / femu_parse_f32 を、Rustの str::parse::<f64> / <f32> とビット列で比べる（不一致が1件でもあれば非0で終わる）。
# C側はASanとUBSanつきでビルドする。入力は test/dec2flt_cases.py（丸めの中点・境界・文献の難例・macOSのabort入力）と
# test/dec2flt_diff.c の gen（乱数の桁列、RTDBの生成器の分布、表現できる値の近く、文法の揺らし）。
#
# 使い方: sh scripts/dec2flt-diff.sh [乱数の件数（既定1000000）] [中点の件数（既定100000）] [seed（既定1）]
# 流しながら比べるので、メモリは件数によらず小さい（中点の分だけはPythonが一度に持つ。20万件ごとに分けて流す）。
set -eu
cd "$(dirname "$0")/.."
count=${1:-1000000}
cases=${2:-100000}
seed=${3:-1}
cc=cc
[ -x /usr/bin/clang ] && cc=/usr/bin/clang
out=build/dec2flt
mkdir -p "$out"
cargo build --quiet --release --locked -j 2 --manifest-path tools/dec2flt-oracle/Cargo.toml
oracle=tools/dec2flt-oracle/target/release/femu-dec2flt-oracle
"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
  -Inative/runtime -Inative/base test/dec2flt_diff.c native/base/femu_dec2flt.c -o "$out/diff"
"$out/diff" gen "$seed" "$count" | "$oracle" | "$out/diff" check
part=0
while [ "$cases" -gt 0 ]; do
  n=$cases
  [ "$n" -gt 200000 ] && n=200000
  python3 -B test/dec2flt_cases.py "$((seed * 1000 + part))" "$n" | "$oracle" | "$out/diff" check
  cases=$((cases - n))
  part=$((part + 1))
done
