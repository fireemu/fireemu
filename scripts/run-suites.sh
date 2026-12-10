#!/bin/sh
# test/suites/*.suiteの各グループを別プロセスで同時に流す。テストは待ち（ソケット、Nodeのワーカー）が大半なので、
# 1プロセスで順に流す（約20秒）より、最長のグループの時間（約5秒）で終わる。
# 使い方: sh scripts/run-suites.sh <テストバイナリ> [--leaks]
#   --leaks: 各グループをmacOSの`leaks --atExit`の下で流し、1件でもリークがあれば失敗にする。
# 環境変数（ASAN_OPTIONSなど）はそのまま各プロセスに渡る。1プロセスで全部を流すときは`make test-serial`。
set -eu
cd "$(dirname "$0")/.."
bin=${1:?usage: run-suites.sh <test binary> [--leaks]}
mode=${2:-}

# 全スイートがどれか1つのグループにちょうど1回入っていること（漏れたスイートは流れないため）。
sh scripts/check-test-suites.sh "$bin" >/dev/null

out=$(mktemp -d "${TMPDIR:-/tmp}/femu-suites.XXXXXX")
pids=""
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  rm -rf "$out"
}
trap cleanup EXIT INT TERM

start=$(date +%s)
for f in test/suites/*.suite; do
  g=$(basename "$f" .suite)
  if [ "$mode" = --leaks ]; then
    FEMU_TEST_SUITE_FILE="$f" MallocStackLogging=1 leaks --atExit -- "$bin" >"$out/$g.log" 2>&1 &
  else
    FEMU_TEST_SUITE_FILE="$f" "$bin" >"$out/$g.log" 2>&1 &
  fi
  echo "$!" >"$out/$g.pid"
  pids="$pids $!"
done

failed=""
for f in test/suites/*.suite; do
  g=$(basename "$f" .suite)
  rc=0
  wait "$(cat "$out/$g.pid")" || rc=$?
  ok=1
  # leaksは、テストが失敗してもリークが無ければ0を返し得るので、テスト自身の完了行も確かめる。
  grep -qE "^(Selected suites passed|All unit, live loopback E2E)" "$out/$g.log" || ok=0
  if [ "$mode" = --leaks ]; then
    grep -qE "^Process [0-9]+: 0 leaks for 0 total leaked bytes" "$out/$g.log" || ok=0
  elif [ "$rc" != 0 ]; then
    ok=0
  fi
  if [ "$ok" = 0 ]; then
    failed="$failed $g"
    echo "== $g (exit $rc)" >&2
    if [ "$mode" = --leaks ]; then
      grep -E "TEST FAILED|leaks for|ROOT LEAK|STACK OF" "$out/$g.log" | head -n 40 >&2 || true
    fi
    tail -n 30 "$out/$g.log" >&2
  fi
done
pids=""

# FEMU_SUITES_RECHECK=1: 失敗したグループを1つずつ単独でもう一度流し、そこでも失敗したものだけを失敗とする。
# ミューテーションのASan再判定（scripts/run-mutation.sh）用。tmtcはこのスクリプトを最大-j本同時に流すので、
# 負荷によるタイムアウトやポートの衝突で失敗し、等価な変異まで検出扱いになっていた（2026-12-10、Ubuntu -j 16で
# `stored > freed`→`>=`が検出扱い。単独では3回とも全スイートが通った）。変異はバイナリに入っているので、
# 本当の検出は単独でも再現する。
if [ -n "$failed" ] && [ "${FEMU_SUITES_RECHECK:-0}" = 1 ]; then
  again=""
  for g in $failed; do
    if FEMU_TEST_SUITE_FILE="test/suites/$g.suite" "$bin" >"$out/$g.recheck.log" 2>&1 &&
       grep -qE "^(Selected suites passed|All unit, live loopback E2E)" "$out/$g.recheck.log"; then
      echo "run-suites: $g は単独で流し直すと通った（同時実行の負荷による失敗として扱わない）" >&2
    else
      again="$again $g"
      tail -n 30 "$out/$g.recheck.log" >&2
    fi
  done
  failed=$again
fi

n=$(/bin/ls test/suites/*.suite | wc -l | tr -d ' ')
if [ -n "$failed" ]; then
  echo "run-suites: 失敗したグループ:$failed" >&2
  exit 1
fi
label="テスト"
[ "$mode" = --leaks ] && label="テスト（リークなし）"
echo "run-suites: ${n}グループの${label}がすべて通った（$(( $(date +%s) - start ))秒）"
