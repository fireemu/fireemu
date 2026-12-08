#!/usr/bin/env bash
# Runs the libFuzzer targets in fuzz/ for a bounded time each and fails on the first finding.
#
#   tools/ci/fuzz-run.sh [seconds-per-target] [target ...]
#
# Default: 60 seconds for every target `cargo fuzz list` prints. The working corpus lives in
# fuzz/corpus/<target> (ignored by git); the committed seeds in fuzz/seeds/<target> are read
# alongside it. A finding is left in fuzz/artifacts/<target>/ with the command that replays it.
# See docs/fuzzing.md.
set -euo pipefail

seconds="${1:-60}"
shift || true
case "$seconds" in
  '' | *[!0-9]*) echo "usage: $0 [seconds-per-target] [target ...]" >&2; exit 2 ;;
esac

cd "$(dirname "$0")/../../fuzz"

# libFuzzer's C++ runtime has to be built by the compiler whose C++ library the linker uses. On
# macOS that is the system clang, whatever `c++` is first on PATH.
if [ "$(uname -s)" = Darwin ]; then
  export CC="${CC:-/usr/bin/clang}" CXX="${CXX:-/usr/bin/clang++}"
fi

if [ "$#" -gt 0 ]; then
  targets=("$@")
else
  targets=()
  while IFS= read -r name; do targets+=("$name"); done < <(cargo fuzz list)
fi

cargo fuzz build

failed=()
for target in "${targets[@]}"; do
  mkdir -p "corpus/$target" "seeds/$target"
  echo "-- fuzz: $target (${seconds}s)"
  if ! cargo fuzz run "$target" "corpus/$target" "seeds/$target" -- \
    -max_total_time="$seconds" -max_len=8192 -timeout=20 -rss_limit_mb=4096 -print_final_stats=1 \
    2> "target/$target.log"; then
    failed+=("$target")
    tail -n 40 "target/$target.log"
  else
    grep -E "stat::number_of_executed_units|stat::new_units_added" "target/$target.log" || true
  fi
done

if [ "${#failed[@]}" -gt 0 ]; then
  echo "fuzz: findings in: ${failed[*]} (inputs under fuzz/artifacts/)" >&2
  exit 1
fi
echo "fuzz: ${#targets[@]} targets, no findings"
