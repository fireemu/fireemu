#!/bin/sh
# Run the named files of test/suites one after another and stop at the first failure.
# For the first pass of a mutation campaign: tmtc runs --test-cmd, by default every suite (about 180 s), for each
# mutant the selected --test-files did not kill, so narrowing --test-files alone does not shorten a campaign.
# Usage: sh scripts/run-mutation.sh --test-files test/suites/30-cel-rules.suite \
#          --test-cmd 'sh scripts/run-suite-files.sh 30-cel-rules' ...
# A mutant killed here is killed by the full run too. One that survives here is undecided: run those again
# with the default test command, selecting them with --candidate ID.
set -eu
[ "$#" -gt 0 ] || { echo "run-suite-files: name at least one file of test/suites" >&2; exit 2; }
unset FEMU_TEST_LIST_SUITES # would list the suites and succeed without running any
for name in "$@"; do
  file=test/suites/$name.suite
  [ -s "$file" ] || { echo "run-suite-files: no suite file $file" >&2; exit 2; }
  FEMU_TEST_SUITE_FILE=$file ./build/test_main
done
