#!/bin/sh
# Cコードのミューテーションテスト（tmtc）を、速く回せる準備をしてから実行する。引数はそのままtmtc analyzeに渡す。
# 1. test/suites/*.suiteが全スイートを1回ずつ含むことを確かめる（tmtcはこの単位で到達したものだけを流す）。
# 2. Prebuild objects with the same compiler that tmtc uses for source replay. The replay copies reuse unchanged objects.
# For direct source replay with sanitizer checks, also prebuild build/test_main_asan before tmtc copies the tree.
# For custom --build-cmd targets, prepare the exact targets at the current revision with the same CFLAGS.
# For example: make -j2 CC="$TMT_REAL_CC" build/test_main_iter build/femu_cli
# On the 95-mutant RTDB sample with tmtc 0.5.0 this reduced total time from 599 to 216 seconds including preparation.
# With tmtc 0.8.0, --source-only also builds objects under build/obj/tmt-source-cc. Keep them for repeat runs
# with the same flags and pass --parse-arg for any required parser flags the incremental build skips.
# 3. 使うtmtcが--sanitizer-build-cmdを持っていれば、生き残った変異をASan+UBSanのビルドでもう一度流す。
#    配列の1つ先を読むだけの変異は通常のビルドでは観測できず、ASanでだけ検出できる。
#    femu_config.cの全行で比べたとき（2026-12-09、522変異）、通常の判定は旧版と全件一致し、
#    ループの上限を1つ広げてテーブルの外を読む6件だけが検出に変わった。実時間は約1.2倍。
#    ASanの再判定を止めるときはFEMU_MUT_NO_SANITIZER=1。
# 使い方: sh scripts/run-mutation.sh [tmtc analyzeの引数...]
#         別のtmtcを使うときはTMTC_EXE=/path/to/tmtc。
#         Do not wrap this in with-port-lock.sh: that would hold the lock for the whole campaign, builds included.
#         In the daytime, scripts/run-mutation-remote.sh moves a campaign off this machine.
#         Set TMT_REAL_CC to select a compiler for prebuild, instrumentation, and source replay.
set -eu
cd "$(dirname "$0")/.."
# --help・-hは実行を始めずに、このスクリプトの説明とtmtc analyzeの引数の説明だけを出す。
case "${1:-}" in
  -h|--help)
    sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
    echo
    "${TMTC_EXE:-tmtc}" analyze --help 2>/dev/null || true
    exit 0 ;;
esac
# 同時に走るミューテーション実行をマシン全体で絞る（既定2本、FEMU_MUT_SLOTSで変更、0で無効）。
# 複数のworktreeから同時に走らせるとCPUが過負荷になり、基準テストがタイムアウトして1件も判定できなくなる
# （2026-12-09、3本同時でload average 76、18コア）。枠はPIDを書いたディレクトリで、持ち主が死んでいれば回収する。
slots=${FEMU_MUT_SLOTS:-2}
slot_root=${FEMU_MUT_SLOT_DIR:-/private/tmp/femu-mutation-slots}
slot_dir=""
release_slot() { [ -n "$slot_dir" ] && rm -rf "$slot_dir"; slot_dir=""; }
ticket=""
# 順番待ち: 先に来た実行から枠を取る。番号札（時刻-PID）を置き、生きている札の中で自分が先頭のときだけ枠を取りに行く。
# 札なしの早い者勝ちでは、後から始めた実行に先を越され続けて2時間25分待った実行があった（2026-12-10）。
my_turn() {
  for t in $(/bin/ls "$slot_root/queue" 2>/dev/null | sort); do
    owner=${t##*-}
    if [ "$slot_root/queue/$t" = "$ticket" ]; then return 0; fi
    if kill -0 "$owner" 2>/dev/null; then return 1; fi
    rm -f "$slot_root/queue/$t"
  done
  return 0
}
if [ "$slots" -gt 0 ]; then
  mkdir -p "$slot_root/queue"
  ticket="$slot_root/queue/$(date +%s)$(printf '%05d' $(($$ % 100000)))-$$"
  : >"$ticket"
  trap 'rm -f "$ticket"; release_slot' EXIT
  trap 'rm -f "$ticket"; release_slot; exit 130' INT
  trap 'rm -f "$ticket"; release_slot; exit 143' TERM
  waited=0
  while [ -z "$slot_dir" ]; do
    n=0
    if ! my_turn; then n=$slots; fi
    while [ "$n" -lt "$slots" ]; do
      cand="$slot_root/slot-$n"
      if mkdir "$cand" 2>/dev/null; then
        echo $$ >"$cand/pid"
        slot_dir=$cand
        break
      fi
      owner=$(cat "$cand/pid" 2>/dev/null || echo "")
      if [ -n "$owner" ] && ! kill -0 "$owner" 2>/dev/null; then
        rm -rf "$cand"
        continue
      fi
      n=$((n + 1))
    done
    if [ -z "$slot_dir" ]; then
      [ "$waited" = 0 ] && echo "run-mutation: ほかのミューテーション実行が${slots}本走っているので、枠が空くのを待つ" >&2
      waited=1
      sleep 15
    fi
  done
  rm -f "$ticket"
fi

# 枠を取っても、マシンがほかの仕事（別セッションのVM、検査、ビルド）で過負荷なら始めない。過負荷のまま始めると
# 基準テストがタイムアウトして1件も判定できない（2026-12-10、枠2本でもload average 109、うち別セッションのVMが6コア）。
# 1分平均のloadがFEMU_MUT_MAX_LOAD（既定はCPU数の3倍、0で無効）を下回るまで、最長FEMU_MUT_LOAD_WAIT秒（既定1800）待つ。
ncpu=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 8)
max_load=${FEMU_MUT_MAX_LOAD:-$((ncpu * 3))}
load_wait=${FEMU_MUT_LOAD_WAIT:-1800}
load_now() { LC_ALL=C uptime | sed 's/.*load average[s]*: *//' | awk '{gsub(",", "", $1); printf "%d", $1}'; }
if [ "$max_load" -gt 0 ]; then
  waited_s=0
  while [ "$(load_now)" -ge "$max_load" ] && [ "$waited_s" -lt "$load_wait" ]; do
    [ "$waited_s" = 0 ] && echo "run-mutation: load average $(load_now) >= ${max_load}なので、下がるのを待つ（最長${load_wait}秒）" >&2
    sleep 30
    waited_s=$((waited_s + 30))
  done
  [ "$waited_s" -ge "$load_wait" ] && echo "run-mutation: ${load_wait}秒待ってもloadが下がらないので、このまま始める（load $(load_now)）" >&2
fi

tmtc=${TMTC_EXE:-tmtc}
# Match the prebuild compiler to tmtc, including toolchains installed outside /usr/bin.
if [ -z "${TMT_REAL_CC:-}" ]; then
  if [ -x /usr/bin/clang ]; then
    TMT_REAL_CC=/usr/bin/clang
  else
    TMT_REAL_CC=$(command -v clang) || {
      echo "run-mutation: clang not found; set TMT_REAL_CC to the compiler path" >&2
      exit 1
    }
  fi
fi
export TMT_REAL_CC
# FEMU_MUT_MEMORY_MAX（例: 24G）があれば、枠を取った後のビルドとtmtcを、その上限・swapなしのsystemdのscopeで走らせる
# （Linux）。枠待ちの間はscopeを作らないので、待っている実行の上限が予算に数えられない（scripts/run-mutation-remote.sh）。
capped=""
if [ -n "${FEMU_MUT_MEMORY_MAX:-}" ] && command -v systemd-run >/dev/null 2>&1; then
  capped="systemd-run --user --scope -q -p MemoryMax=$FEMU_MUT_MEMORY_MAX -p MemorySwapMax=0"
fi
$capped make -j"${TMT_BUILD_JOBS:-8}" CC="$TMT_REAL_CC" build/test_main build/femu_cli >/dev/null
# The summary goes to stderr: tmtc writes its JSON or Markdown report on stdout.
sh scripts/check-test-suites.sh >&2
if [ "${FEMU_MUT_NO_SANITIZER:-0}" != 1 ] && "$tmtc" analyze --help 2>&1 | grep -q -- '--sanitizer-build-cmd'; then
  # ASanのオブジェクトもクローン元に作っておき、変異したファイルだけをコンパイルし直させる。
  $capped make -j"${TMT_BUILD_JOBS:-8}" build/test_main_asan >/dev/null
  $capped "$tmtc" analyze \
    --sanitizer-build-cmd "make -j${TMT_BUILD_JOBS:-8} build/test_main_asan build/femu_cli" \
    --sanitizer-test-cmd "sh scripts/tmt-sanitizer-test.sh" \
    "$@"
else
  $capped "$tmtc" analyze "$@"
fi
