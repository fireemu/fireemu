#!/bin/sh
# 使い方: sh scripts/prove-kernel.sh [--translate-only] <label>...
#
# 名指したPALカーネルだけを、verify-pal.sh と同じフラグ・検査（PALの診断、include名、依存モジュールの計画、
# 契約の一致したカーネル間の信頼）で証明する。証明が頼るカーネル（翻訳単位がincludeするファイルを登録元とするもの、
# 計画が求めた契約を証明するもの）も一緒に登録する。名指したカーネルが1つでも落ちたら非0で終わる。
#
# - verify-pal.sh と verify-lib.sh は変えない（その内容がキャッシュの鍵）。登録だけを差し替えた写しを build/ に作り、
#   $0 を scripts/verify-pal.sh として読み込むので、依存のカーネルは本来の成功証跡（build/pal-proof/*.ok）を使える。
# - 名指したカーネルの証跡は使わない（FEMU_TRUSTED_STAMPS から外す）。毎回F*にかけ、.checked の再利用はF*が
#   生成モジュールの内容で判定する。変異したソースは別の生成物になるので、前の成功を引き継がない。
# - tmtc の --test-cmd に使える: tmtc は変異ごとにプロジェクトの写しを作り、その根でこのコマンドを流す。
#   --build-cmd には --translate-only（PALの変換と診断の検査だけ）を渡すと、PALが受け付けない変異を「ビルド不能」に
#   分けられる（証明の失敗と混ぜない）。
# - 終了コード: 0 証明できた、1 F*が証明を拒んだ（ログに `* Error N` がある）、3 それ以外で判定できなかった（メモリの
#   見張り番に止められた、道具の不具合、ゲートの拒否など）、2 使い方の誤り。tmtc 0.21.0 以降は --test-killed-exit 1 を
#   付けると、3 を「検出」に数えず error として分ける。
#   並列は FEMU_VERIFY_JOBS（写し1つあたりのF*の数）と tmtc -j の積で決まる。
set -eu
# 枠1つにつきF*は既定で2本まで。指定がないとverify-pal.shはCPU数から決め（18コアのMacで12本）、下の枠の上限が効かない。
FEMU_VERIFY_JOBS=${FEMU_VERIFY_JOBS:-2}
export FEMU_VERIFY_JOBS
cd "$(dirname "$0")/.."
mode=""
if [ "${1:-}" = --translate-only ]; then
  mode=--translate-only
  shift
fi
if [ "$#" -eq 0 ]; then
  echo "usage: sh scripts/prove-kernel.sh [--translate-only] <label>..." >&2
  exit 2
fi
# 並行するレーンの証明でMacが過負荷にならないよう、機械全体で同時に走る証明の数を抑える（2026-12-18に、5つのレーンの
# F*が16本重なって負荷平均が85になった）。空きが出るまで1秒ごとに待つ。ロックはlockfのプロセスが持つので、落ちても残らない。
# 変換だけの実行は短いので数えない。lockfのない機械（Linux）では、枠は scripts/verify-pal-remote.sh が管理する。
if [ -z "$mode" ] && [ -z "${FEMU_PROVE_SLOT_HELD:-}" ] && command -v lockf >/dev/null 2>&1; then
  slots=/private/tmp/femu-prove-slots.$(id -u)
  mkdir -p "$slots"
  while :; do
    n=0
    while [ "$n" -lt "${FEMU_PROVE_SLOTS:-8}" ]; do
      n=$((n + 1))
      held=0
      FEMU_PROVE_SLOT_HELD=$n lockf -s -k -t 0 "$slots/$n" sh scripts/prove-kernel.sh "$@" || held=$?
      [ "$held" -eq 75 ] || exit "$held"
    done
    sleep 1
  done
fi
mkdir -p build/prove-kernel build/pal-proof
work=$(mktemp -d "$PWD/build/prove-kernel/run.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'rm -rf "$work"; exit 130' INT
trap 'rm -rf "$work"; exit 143' TERM

# 使ってよい証跡の一覧。呼び出し側が FEMU_TRUSTED_STAMPS を渡したら、その中だけから選ぶ。
if [ -n "${FEMU_TRUSTED_STAMPS:-}" ]; then
  cp "$FEMU_TRUSTED_STAMPS" "$work/stamps.all"
else
  find build/pal-proof -maxdepth 1 -name '*.ok' -type f | sed 's|.*/||' | LC_ALL=C sort > "$work/stamps.all"
fi

added=""
round=0
while :; do
  round=$((round + 1))
  # shellcheck disable=SC2086
  python3 -I scripts/prove-kernel.py select scripts/verify-pal.sh "$work/verify-pal.sh" "$work/stamps.all" \
    "$work/stamps" "$@" $added $mode > "$work/selected"
  sed 's/^/[prove-kernel] /' "$work/selected"
  set +e
  FEMU_TRUSTED_STAMPS="$work/stamps" sh -c ". '$work/verify-pal.sh'" scripts/verify-pal.sh > "$work/log" 2>&1
  rc=$?
  set -e
  cat "$work/log"
  if [ -n "$mode" ]; then
    exit "$rc"
  fi
  # 計画の段階で、写しに無いカーネルの契約を求められたら、それを証明するカーネルを足してやり直す（スケジュール前なので安い）。
  need=$(sed -n 's/.*: no registered kernel proves this contract of \([A-Za-z0-9_]*\).*/\1/p' "$work/log" | LC_ALL=C sort -u)
  if [ "$rc" -eq 0 ] || [ -z "$need" ] || [ "$round" -ge 4 ] || grep -q '^\[pal [0-9]*\]' "$work/log"; then
    break
  fi
  for fn in $need; do
    added="$added --add $fn"
  done
  echo "[prove-kernel] adding the kernels that prove:$added"
done

# 名指したカーネルの判定を確かめる（依存のカーネルが落ちても非0になるのは verify-pal と同じ）。
# 落ちた理由の最初の1行（F*のエラー番号、ゲートの拒否）を標準エラーに出す。tmtc --trial-stderr はこの末尾を記録するので、
# 変異が契約で落ちたのか（Error 19: assertion failed など）、型や変換で落ちたのかを後から分けられる。
status=0
reason=$(grep -m1 -E '\* Error [0-9]+|^\[pal\] |error:' "$work/log" | cut -c1-240 || true)
for label do
  if ! grep -Eq "^\[pal [0-9]+\] ${label} +OK " "$work/log"; then
    echo "[prove-kernel] ${label}: NOT PROVED${reason:+ ($reason)}" >&2
    status=1
  fi
done
if [ "$rc" -ne 0 ]; then
  status=1
fi
if [ "$status" -ne 0 ] && ! grep -Eq '^\* Error [0-9]+' "$work/log"; then
  status=3
fi
exit "$status"
