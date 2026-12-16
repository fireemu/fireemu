# 検証スクリプト共通の並列ジョブプールとコンテンツアドレスキャッシュ（POSIX sh、sourceして使う）。
#
# 使い方:
#   . scripts/verify-lib.sh
#   femu_verify_init <layer> <cache_dir> "$@"   # --no-cache / --force / FEMU_VERIFY_NOCACHE=1 を解釈
#   femu_schedule <label> <digest|-> <cmd> [args...]   # digestが"-"ならキャッシュしない
#   femu_finish "<成功時の要約>"
# FEMU_TRUSTED_STAMPS（1行1ファイル名の一覧）を設定すると、そこに載っている証跡だけを使う。
#
# 成功証跡は <cache_dir>/<label>@<digest>.ok に置く。digestにはツールのバージョン・フラグ・
# 入力の内容（プリプロセス後のCなど）をすべて含めること。キャッシュに入るのは成功だけで、
# 失敗は毎回やり直す。

femu_sha256_stdin() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  else
    openssl dgst -sha256 | awk '{print $NF}'
  fi
}

femu_detect_jobs() {
  if [ -n "${FEMU_VERIFY_JOBS:-}" ]; then
    echo "$FEMU_VERIFY_JOBS"
    return
  fi
  n=$(sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
  # 多コア機ではデスクトップ用に2コア残し、上限は12（F*もCBMCも1ジョブ数百MB〜数GBを使う）。
  if [ "$n" -gt 8 ] 2>/dev/null; then
    n=$((n - 2))
    if [ "$n" -gt 12 ]; then
      n=12
    fi
  elif [ "$n" -lt 1 ] 2>/dev/null; then
    n=1
  fi
  echo "$n"
}

femu_verify_init() {
  FEMU_LAYER=$1
  FEMU_CACHE_DIR=$2
  shift 2
  FEMU_NO_CACHE=${FEMU_VERIFY_NOCACHE:-0}
  FEMU_REST_ARGS=""
  for arg in "$@"; do
    case "$arg" in
      --no-cache|--force) FEMU_NO_CACHE=1 ;;
      *) FEMU_REST_ARGS="${FEMU_REST_ARGS:+$FEMU_REST_ARGS }$arg" ;;
    esac
  done
  FEMU_JOBS=$(femu_detect_jobs)
  mkdir -p "$FEMU_CACHE_DIR"
  FEMU_SCRATCH=$(mktemp -d "${FEMU_CACHE_DIR}/run.XXXXXX")
  # 検証手順そのもの（呼び出し元スクリプトとこのライブラリ）もキャッシュキーに入れる。
  # 判定処理やフラグの組み立てを直したのに、古い成功証跡で CACHED になるのを防ぐ。
  # ただし検証項目の登録（`# femu-registry-begin`〜`# femu-registry-end`の行）は外す。各項目のキーが自分の引数と
  # 入力を含むので、項目を足したり消したりしても、他の項目の証跡はそのまま使える。
  FEMU_SCRIPT_ID=$({ sed '/^# femu-registry-begin/,/^# femu-registry-end/d' "$0"; cat scripts/verify-lib.sh; } | femu_sha256_stdin)
  trap 'femu_cleanup' EXIT
  trap 'femu_cleanup; exit 130' INT
  trap 'femu_cleanup; exit 143' TERM
  FEMU_JOB_COUNT=0
  FEMU_PIDS=""
  FEMU_ACTIVE=0
  FEMU_T_START=$(date +%s)
}

# pid とその子孫をすべて終了させる（PID単位。ジョブのサブシェルの下にいる cbmc / fstar / java まで届かせる）。
femu_kill_tree() {
  for child in $(ps -ax -o pid=,ppid= | awk -v parent="$1" '$2 == parent { print $1 }'); do
    femu_kill_tree "$child"
  done
  kill -TERM "$1" 2>/dev/null || true
}

# 終了・中断時の後始末。実行中のジョブを残さず止めてから作業ディレクトリを消す。
femu_cleanup() {
  trap - EXIT INT TERM
  for pid in ${FEMU_PIDS:-}; do
    femu_kill_tree "$pid"
  done
  for pid in ${FEMU_PIDS:-}; do
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$FEMU_SCRATCH"
}

# バックグラウンドのサブシェルで実行される1ジョブ。結果は連番の .log / .rc に分けて書く。
femu_run_job() {
  idx=$1
  label=$2
  digest=$3
  shift 3
  num=$(printf '%03d' "$idx")
  logf="${FEMU_SCRATCH}/${num}.log"
  rcf="${FEMU_SCRATCH}/${num}.rc"
  stamp=""
  short_dig="nocache"
  if [ "$digest" != "-" ]; then
    digest=$(printf '%s\n%s\n' "$digest" "$FEMU_SCRIPT_ID" | femu_sha256_stdin)
    stamp="${FEMU_CACHE_DIR}/${label}@${digest}.ok"
    short_dig=$(printf '%.12s' "$digest")
  fi

  if [ -n "$stamp" ] && [ "$FEMU_NO_CACHE" = "0" ] && [ -f "$stamp" ] &&
    { [ -z "${FEMU_TRUSTED_STAMPS:-}" ] || grep -qxF "${stamp##*/}" "$FEMU_TRUSTED_STAMPS"; }; then
    printf '[%s %s] %-52s CACHED (%s)\n' "$FEMU_LAYER" "$num" "$label" "$short_dig" >"$logf"
    echo 0 >"$rcf"
    return 0
  fi

  t0=$(date +%s)
  # `if cmd` や `cmd && ...` の中では set -e が無効になり、ジョブ関数の途中の失敗が握りつぶされる。
  # 条件文の外に置いたサブシェルで実行し、終了コードを後から読む。
  set +e
  (
    set -e
    "$@"
  ) >"${logf}.raw" 2>&1
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    dt=$(($(date +%s) - t0))
    summary=""
    if [ -n "${FEMU_SUMMARY_RE:-}" ]; then
      summary=$(grep -E "$FEMU_SUMMARY_RE" "${logf}.raw" | tail -n 1 || true)
    fi
    if [ -n "$stamp" ]; then
      rm -f "${FEMU_CACHE_DIR}/${label}@"*.ok
      printf '%s\n' "${summary:-ok}" >"$stamp"
    fi
    printf '[%s %s] %-52s OK (%ss) %s\n' "$FEMU_LAYER" "$num" "$label" "$dt" "$summary" >"$logf"
    rm -f "${logf}.raw"
    echo 0 >"$rcf"
  else
    {
      printf '[%s %s] %-52s FAILED (exit=%d)\n' "$FEMU_LAYER" "$num" "$label" "$rc"
      cat "${logf}.raw"
    } >"$logf"
    rm -f "${logf}.raw"
    echo "$rc" >"$rcf"
  fi
}

# 実行中のジョブのどれか1つが終わるまで待ち、そのスロットを空ける。
# POSIX shには `wait -n` が無いので、PID単位の生存確認（kill -0）を短い間隔で繰り返す。
femu_wait_any() {
  while :; do
    remaining=""
    reaped=0
    for pid in $FEMU_PIDS; do
      if [ "$reaped" = "0" ] && ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid" || true
        reaped=1
      else
        remaining="${remaining:+$remaining }$pid"
      fi
    done
    if [ "$reaped" = "1" ]; then
      FEMU_PIDS=$remaining
      FEMU_ACTIVE=$((FEMU_ACTIVE - 1))
      return 0
    fi
    sleep 0.1
  done
}

femu_schedule() {
  FEMU_JOB_COUNT=$((FEMU_JOB_COUNT + 1))
  while [ "$FEMU_ACTIVE" -ge "$FEMU_JOBS" ]; do
    femu_wait_any
  done
  femu_run_job "$FEMU_JOB_COUNT" "$@" &
  FEMU_PIDS="${FEMU_PIDS:+$FEMU_PIDS }$!"
  FEMU_ACTIVE=$((FEMU_ACTIVE + 1))
}

# 全ジョブを待ち、番号順にログを出す。1つでも失敗（または結果ファイル欠落）なら非0で終了する。
femu_finish() {
  while [ "$FEMU_ACTIVE" -gt 0 ]; do
    femu_wait_any
  done
  failed=0
  i=1
  while [ "$i" -le "$FEMU_JOB_COUNT" ]; do
    num=$(printf '%03d' "$i")
    if [ -f "${FEMU_SCRATCH}/${num}.log" ]; then
      cat "${FEMU_SCRATCH}/${num}.log"
    fi
    if [ ! -f "${FEMU_SCRATCH}/${num}.rc" ] || [ "$(cat "${FEMU_SCRATCH}/${num}.rc")" != "0" ]; then
      echo "[$FEMU_LAYER $num] no successful result recorded" >&2
      failed=1
    fi
    i=$((i + 1))
  done
  if [ "$failed" != "0" ]; then
    echo "[$FEMU_LAYER] verification FAILED." >&2
    exit 1
  fi
  echo "$1 (jobs=${FEMU_JOBS}, $(($(date +%s) - FEMU_T_START))s)"
}
