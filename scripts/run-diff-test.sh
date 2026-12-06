#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

cargo run --release --manifest-path tools/diff-oracle/Cargo.toml -- diff ./build/femu_cli
