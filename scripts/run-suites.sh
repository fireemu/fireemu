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

n=$(/bin/ls test/suites/*.suite | wc -l | tr -d ' ')
if [ -n "$failed" ]; then
  echo "run-suites: 失敗したグループ:$failed" >&2
  exit 1
fi
label="テスト"
[ "$mode" = --leaks ] && label="テスト（リークなし）"
echo "run-suites: ${n}グループの${label}がすべて通った（$(( $(date +%s) - start ))秒）"
