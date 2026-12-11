#!/bin/sh
# Run every test suite in a separate process. Set FEMU_SUITES_JOBS to cap concurrency.
set -eu
cd "$(dirname "$0")/.."
exec python3 scripts/run-suites.py "$@"
