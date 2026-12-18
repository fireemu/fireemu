#!/bin/sh
# Mac用のメモリの見張り番。証明や検査の重いプロセス（z3、fstar.exe、テストの実行ファイル、cbmc、clang）が1つで
# 上限を超えたら、または機械全体の空きが下限を切ったらその中で最大のものを、PIDとプロセス名を確かめてSIGTERM
# （5秒後に残っていればSIGKILL）で止める。macOSでは ulimit -v が効かず、systemd-run のような上限もないため。
# 2026-12-18、並行レーンの証明とASanの検査が重なった頃にMacがメモリ不足でハングした（原因は特定できていない）。
#
# 使い方: sh scripts/mem-guard.sh   （止めるまで回る。ログは ~/.claude/logs/femu-mem-guard.log）
#   FEMU_GUARD_PROC_GB（既定16）、FEMU_GUARD_MIN_LEVEL（kern.memorystatus_level の下限、既定25）
set -u
limit_kb=$(( ${FEMU_GUARD_PROC_GB:-16} * 1048576 ))
min_level=${FEMU_GUARD_MIN_LEVEL:-25}
log=$HOME/.claude/logs/femu-mem-guard.log
mkdir -p "$(dirname "$log")"
heavy='^(z3|z3-[0-9.]+|fstar\.exe|test_main|test_main_asan|test_main_iter|cbmc|goto-cc|clang|pal)$'
stop() {
  pid=$1 why=$2
  name=$(ps -o comm= -p "$pid" 2>/dev/null | sed 's#.*/##')
  printf '%s\n' "$name" | grep -Eq "$heavy" || return 0
  echo "$(date '+%F %T') stop $pid $name: $why" >>"$log"
  kill -TERM "$pid" 2>/dev/null
  sleep 5
  if kill -0 "$pid" 2>/dev/null && [ "$(ps -o comm= -p "$pid" 2>/dev/null | sed 's#.*/##')" = "$name" ]; then
    kill -KILL "$pid" 2>/dev/null
  fi
}
echo "$(date '+%F %T') start: per-process ${FEMU_GUARD_PROC_GB:-16}GB, memorystatus_level >= $min_level" >>"$log"
while :; do
  rows=$(ps -axo pid=,rss=,comm= | awk '{n=$3; sub(/.*\//,"",n); print $1, $2, n}' | grep -E " (z3|z3-[0-9.]+|fstar\.exe|test_main|test_main_asan|test_main_iter|cbmc|goto-cc|clang|pal)$" | sort -k2 -nr)
  echo "$rows" | while read -r pid rss name; do
    [ -n "$pid" ] && [ "$rss" -gt "$limit_kb" ] && stop "$pid" "rss ${rss}KB over the per-process limit"
  done
  level=$(sysctl -n kern.memorystatus_level 2>/dev/null || echo 100)
  if [ "$level" -lt "$min_level" ]; then
    top=$(echo "$rows" | head -1)
    [ -n "$top" ] && stop "${top%% *}" "memorystatus_level $level below $min_level (largest heavy process)"
  fi
  sleep 5
done
