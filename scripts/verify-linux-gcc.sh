#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Stage the Linux runner for the offline VM. Only the VM executes it.
archive=node-v24.14.0-linux-arm64.tar.xz
sha=e7adfca03d9173276114a6f2219df1a7d25e1bfd6bbd771d3f839118a2053094
stage=$(mktemp -d "${TMPDIR:-/tmp}/femu-linux-gcc.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 130' HUP INT TERM
# Hand the VM only the files git would check out (tracked, plus new files that are not
# ignored). sbx refuses a tree holding an absolute symlink, and a worktree may keep one in
# its ignored .worktree/ (the reference checkout).
mkdir "$stage/src"
git ls-files -z --cached --others --exclude-standard | xargs -0 sh -c 'for f; do [ -e "$f" ] || [ -L "$f" ] && printf "%s\0" "$f"; done' sh |
  tar --null -T - -cf - | tar -xf - -C "$stage/src"
curl -fsSL "https://nodejs.org/dist/v24.14.0/$archive" -o "$stage/src/$archive"
echo "$sha  $stage/src/$archive" | shasum -a 256 -c -
sbx vault --image rust:1.100-bookworm --cwd "$stage/src" --cpus 4 --memory 8G -- bash -ec '
  test "$(uname -m)" = aarch64
  gcc --version
  mkdir /tmp/node-bin
  tar -xJf "$1" -C /tmp/node-bin --strip-components=2 node-v24.14.0-linux-arm64/bin/node
  export PATH="/tmp/node-bin:$PATH"
  node --version
  # Discard host objects only in the disposable clone.
  rm -rf build
  time -p make -j4 CC=gcc build/femu_cli build/test_main
  time -p FEMU_SUITES_JOBS=4 sh scripts/run-suites.sh ./build/test_main
' bash "$archive"
