#!/bin/sh
# Force locale-independent ordering for sort and comm (Japanese Linux locales change collation order).
export LC_ALL=C
# Verify that test/suites/*.suite contains every suite from test/test_main.c exactly once.
# tmtc's per-file test selection runs only these manifests, so omitted suites never judge mutants.
# Usage: sh scripts/check-test-suites.sh [test binary] (default: build/test_main)
set -eu
cd "$(dirname "$0")/.."
# Keep the CLI assignments tied to the validated daemon limits (fireemu.toml / FIREEMU_* overrides).
for binding in \
  "max_conns=(size_t)owned->config.max_connections" \
  "h2_max_concurrent_streams=(uint32_t)owned->config.h2_max_concurrent_streams" \
  "max_active_tx=(size_t)owned->config.max_active_transactions"
do
  field=${binding%%=*}
  actual=$(sed -n "s/^[[:space:]]*cfg[.]${field}[[:space:]]*=[[:space:]]*\([^;]*\);.*/\1/p" tools/femu_cli.c)
  if [ "$actual" != "${binding#*=}" ]; then
    echo "check-test-suites: expected CLI $binding (got: $actual)" >&2
    exit 1
  fi
done
bin=${1:-./build/test_main}
all=$(FEMU_TEST_LIST_SUITES=1 "$bin")
if [ -z "$all" ]; then
  echo "check-test-suites: the test binary listed no suites" >&2
  exit 1
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/femu-suites.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
printf '%s\n' "$all" | sort > "$tmp/binary"
sed 's/#.*//; s/[[:space:]]//g; /^$/d' test/suites/*.suite | sort > "$tmp/listed"
uniq -d "$tmp/binary" > "$tmp/binary-dups"
uniq -d "$tmp/listed" > "$tmp/listed-dups"
sort -u "$tmp/binary" > "$tmp/binary-set"
sort -u "$tmp/listed" > "$tmp/listed-set"
comm -23 "$tmp/binary-set" "$tmp/listed-set" > "$tmp/missing"
comm -13 "$tmp/binary-set" "$tmp/listed-set" > "$tmp/unknown"
status=0
for entry in "binary-dups:duplicate binary suites" "listed-dups:duplicate manifest suites" "missing:missing manifest suites" "unknown:unknown manifest suites"; do
  file=${entry%%:*}
  label=${entry#*:}
  if [ -s "$tmp/$file" ]; then
    printf 'check-test-suites: %s: ' "$label" >&2
    cat "$tmp/$file" >&2
    status=1
  fi
done
if [ "$status" = 0 ]; then
  echo "check-test-suites: $(wc -l < "$tmp/binary-set" | tr -d ' ') suites in $(/bin/ls test/suites/*.suite | wc -l | tr -d ' ') files"
fi
exit "$status"
