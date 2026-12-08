#!/bin/sh
# 全検証レイヤを並列に実行し、結果をレイヤ順にまとめて出す。
#
#   sh scripts/verify-all.sh            キャッシュを使う（変更の無いレイヤ・ハーネスは即座に通る）
#   sh scripts/verify-all.sh --no-cache すべて検証し直す（リリース前・ツール更新後）
#
# 形式検証（PICT / TLA+ / SMT / F* / PAL / CBMC）は互いに独立なので同時に走らせる。
# ビルドを共有する make 系（test → test-asan → test-leaks → fuzz-replay → diff-test）は1本の列で順に実行する。
set -u
cd "$(dirname "$0")/.."

pass_args=""
for arg in "$@"; do
  case "$arg" in
    --no-cache|--force) pass_args="--no-cache" ;;
    *)
      echo "Unknown option: $arg (supported: --no-cache)" >&2
      exit 1
      ;;
  esac
done

mkdir -p build
logs=$(mktemp -d build/verify-all.XXXXXX)
pids=""

kill_tree() {
  for child in $(ps -ax -o pid=,ppid= | awk -v parent="$1" '$2 == parent { print $1 }'); do
    kill_tree "$child"
  done
  kill -TERM "$1" 2>/dev/null || true
}

# 終了・中断時に、走っている層（とその下の検証プロセス）を残さず止める。
cleanup() {
  trap - EXIT INT TERM
  for pid in $pids; do
    kill_tree "$pid"
  done
  rm -rf "$logs"
}
trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
t_start=$(date +%s)

run_layer() {
  name=$1
  shift
  t0=$(date +%s)
  if "$@" >"$logs/$name.log" 2>&1; then
    echo "ok $(($(date +%s) - t0))" >"$logs/$name.status"
  else
    echo "FAILED $(($(date +%s) - t0))" >"$logs/$name.status"
  fi
}

run_make_chain() {
  for target in test test-asan test-leaks fuzz-replay diff-test; do
    run_layer "$target" make "$target"
    if ! grep -q '^ok' "$logs/$target.status"; then
      return 0 # 後続はビルドを共有するので、失敗したらそこで止める
    fi
  done
}

# 重い層に並列度を譲るため、同時に走る層の数だけ各層の並列度を控えめにする。
FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-6}
export FEMU_VERIFY_JOBS

run_layer verify-pict sh scripts/verify-pict.sh &
pids="$pids $!"
for layer in tla smt fstar pal cbmc; do
  # shellcheck disable=SC2086
  run_layer "verify-$layer" sh "scripts/verify-$layer.sh" $pass_args &
  pids="$pids $!"
done
run_make_chain &
pids="$pids $!"
for pid in $pids; do
  wait "$pid" || true
done
pids=""

failed=0
for name in verify-pict verify-tla verify-smt verify-fstar verify-pal verify-cbmc test test-asan test-leaks fuzz-replay diff-test; do
  if [ ! -f "$logs/$name.status" ]; then
    printf '%-14s SKIPPED (an earlier build step failed)\n' "$name"
    failed=1
    continue
  fi
  read -r status secs <"$logs/$name.status"
  if [ "$status" = "ok" ]; then
    printf '%-14s ok (%ss)  %s\n' "$name" "$secs" "$(tail -n 1 "$logs/$name.log")"
  else
    printf '%-14s FAILED (%ss)\n' "$name" "$secs"
    cat "$logs/$name.log"
    failed=1
  fi
done

if [ "$failed" != "0" ]; then
  echo "verify-all FAILED ($(($(date +%s) - t_start))s)." >&2
  exit 1
fi
echo "verify-all: every layer passed ($(($(date +%s) - t_start))s)."
