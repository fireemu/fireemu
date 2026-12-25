#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Stage the Linux runner for the offline VM. Only the VM executes it.
archive=node-v24.14.0-linux-arm64.tar.xz
sha=e7adfca03d9173276114a6f2219df1a7d25e1bfd6bbd771d3f839118a2053094
stage=$(mktemp -d "${TMPDIR:-/tmp}/femu-linux-gcc.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
trap 'exit 130' HUP INT TERM
# Never mount untracked inputs. Check each process independently before starting the VM.
mkdir "$stage/src"
git ls-files -z --cached > "$stage/tracked"
git ls-files -z --others --exclude-standard > "$stage/untracked"
if [ -s "$stage/untracked" ]; then
  echo "Linux GCC verification requires all non-ignored files to be tracked. Review untracked files first." >&2
  exit 1
fi
check_tree() {
  python3 - "$stage/tracked" "$1" <<'PY'
import os
import stat
import sys

with open(sys.argv[1], "rb") as manifest:
    paths = manifest.read().split(b"\0")
if paths.pop() or not paths or len(set(paths)) != len(paths):
    sys.exit("Invalid Git file list")
os.chdir(sys.argv[2])

def kind(path):
    mode = os.lstat(path).st_mode
    if stat.S_ISLNK(mode):
        return b"L"
    if stat.S_ISREG(mode):
        return b"F"
    sys.exit("Expected a regular file or symlink")

if sys.argv[2] != ".":
    def entries(directory):
        with os.scandir(directory) as children:
            for child in children:
                if child.is_dir(follow_symlinks=False):
                    yield from entries(child.path)
                else:
                    yield os.path.relpath(child.path, b".")
    if set(entries(b".")) != set(paths):
        sys.exit("Staged files differ from the Git file list")
for path in paths:
    parent = os.path.dirname(path)
    while parent:
        if os.path.isabs(parent):
            sys.exit("Invalid tracked path")
        if not stat.S_ISDIR(os.lstat(parent).st_mode):
            sys.exit("Expected a directory in a tracked path")
        parent = os.path.dirname(parent)
    sys.stdout.buffer.write(kind(path))
PY
}
check_tree . > "$stage/types"
COPYFILE_DISABLE=1 tar --no-recursion --null -T "$stage/tracked" -cf "$stage/tree.tar"
tar -xf "$stage/tree.tar" -C "$stage/src"
check_tree "$stage/src" > "$stage/staged-types"
cmp "$stage/types" "$stage/staged-types"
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
