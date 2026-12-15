#!/bin/sh
set -eu
root=$(pwd)
tmp=$(mktemp -d)
cleanup() {
  if [ -n "${owner:-}" ]; then wait "$owner" || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
export TMPDIR="$tmp" FEMU_PORT_LOCK_FILE="$tmp/port.lock"
unset FEMU_PORT_LOCK_HELD
lock="$root/scripts/with-port-lock.sh"
sh "$lock" sh -c 'echo ready >"$TMPDIR/ready"; sleep 1; echo done >"$TMPDIR/done"' &
owner=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
  test -f "$tmp/ready" && break
  kill -0 "$owner" || exit 1
  sleep 0.1
done
test -f "$tmp/ready"
(cd "$tmp" && sh "$lock" test -f "$tmp/done") 2>"$tmp/wait"
wait "$owner"
owner=
test "$(grep -c 'Waiting' "$tmp/wait")" = 1
while read -r depth result diagnostic; do
  case "$depth" in
    Depth) continue ;;
    direct) set -- sh "$lock" ;;
    nested) set -- sh "$lock" sh "$lock" ;;
  esac
  case "$diagnostic" in
    none) message="ordinary output" ;;
    numeric) message="[Errno 49]" ;;
    symbolic) message=EADDRNOTAVAIL ;;
  esac
  expected=0
  hints=0
  if [ "$result" = failure ]; then
    expected=75
    if [ "$diagnostic" != none ]; then hints=1; fi
  fi
  status=0
  "$@" sh -c 'echo "$1" >&2; exit "$2"' sh "$message" "$expected" 2>"$tmp/error" || status=$?
  test "$status" = "$expected"
  test "$(grep -c 'Ephemeral ports' "$tmp/error")" = "$hints"
done <verification/pict/port_lock.tsv
