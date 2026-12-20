#!/bin/sh
# tmtc build_cmd. tmtc invokes this for two kinds of builds:
# - Baseline build (CC=.../tmt-cc): embeds mutant IDs per run, so previous objects cannot be reused; rebuild all.
# - Source replay (CC=TMT_REAL_CC): reuse the ordinary objects copied from the original tree.
#   scripts/run-mutation.sh builds them with the same compiler before tmtc starts.
set -eu
jobs=${TMT_BUILD_JOBS:-8}
case "${CC:-cc}" in
  */tmt-cc | tmt-cc) exec make -B -j"$jobs" build/test_main build/femu_cli ;;
  *) exec make -j"$jobs" build/test_main build/femu_cli ;;
esac
