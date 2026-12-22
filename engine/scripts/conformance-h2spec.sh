#!/bin/sh
# Runs h2spec v2.6.0 (HTTP/2 conformance, RFC 7540/9113 and RFC 7541) against the Firestore h2c listener and checks
# its failures against test/conformance/h2spec_known_failures.json.
#
# h2spec is third-party code, so it runs only inside the disposable VM (`sbx vault`). The VM image has no compilers,
# so both binaries are cross-built here for Linux: h2spec with Go (CGO off, the pinned commit and its go.sum), and
# femu_cli with `zig cc` against musl and a static zlib 1.3.1 (checked by SHA-256). femu_cli is built in its own
# copy of the sources under build/h2spec-linux, so the host's build/ objects and binaries are left alone.
# Needs: zig, go, curl, sbx. Usage: sh scripts/conformance-h2spec.sh
set -eu
cd "$(dirname "$0")/.."
for tool in zig go curl sbx; do
  command -v "$tool" >/dev/null || { echo "conformance-h2spec: $tool not found" >&2; exit 2; }
done
case "$(uname -m)" in
  arm64 | aarch64) zarch=aarch64 goarch=arm64 ;;
  x86_64) zarch=x86_64 goarch=amd64 ;;
  *) echo "conformance-h2spec: unsupported machine $(uname -m)" >&2; exit 2 ;;
esac
out=build/h2spec-linux
mkdir -p "$out"
zcc="zig cc -target $zarch-linux-musl"

# zlib, static, for the target
zlib_ver=1.3.1
zlib_sha=9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23
if [ ! -f "$out/zlib/libz.a" ]; then
  mkdir -p "$out/zlib-src" "$out/zlib"
  tarball="$out/zlib-$zlib_ver.tar.gz"
  [ -f "$tarball" ] || curl -sSfL "https://zlib.net/fossils/zlib-$zlib_ver.tar.gz" -o "$tarball"
  echo "$zlib_sha  $tarball" | shasum -a 256 -c - >/dev/null
  tar -xzf "$tarball" -C "$out/zlib-src"
  for f in adler32 crc32 deflate infback inffast inflate inftrees trees zutil compress uncompr gzclose gzlib gzread \
    gzwrite; do
    $zcc -O2 -DHAVE_UNISTD_H -DHAVE_STDARG_H -c "$out/zlib-src/zlib-$zlib_ver/$f.c" -o "$out/zlib/$f.o"
  done
  zig ar rcs "$out/zlib/libz.a" "$out"/zlib/*.o
  cp "$out/zlib-src/zlib-$zlib_ver/zlib.h" "$out/zlib-src/zlib-$zlib_ver/zconf.h" "$out/zlib/"
fi

# femu_cli for the target, from a copy of the tracked and new (not ignored) sources
mkdir -p "$out/src"
git ls-files -co --exclude-standard Makefile native tools test | tar -cf - -T - | tar -xf - -C "$out/src"
zlib_abs=$(cd "$out/zlib" && pwd)
make -C "$out/src" -j"${H2SPEC_JOBS:-4}" build/femu_cli \
  CC="$zcc -D_DEFAULT_SOURCE" CFLAGS="-std=c11 -O3 -Wall -Wextra -Werror -I$zlib_abs" \
  LDFLAGS="-lm -pthread -static -L$zlib_abs" > "$out/build.log" 2>&1 || { tail -30 "$out/build.log"; exit 1; }
cp "$out/src/build/femu_cli" "$out/femu_cli"

# h2spec for the target
sh test/external/fetch.sh h2spec
(cd build/external/h2spec && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOFLAGS=-mod=readonly \
  go build -p "${H2SPEC_JOBS:-4}" -trimpath -o ../../h2spec-linux/h2spec ./cmd/h2spec)

rm -f "$out/report.txt" "$out/junit.xml"
# Only the two executables and the runner belong in the VM. Worktree links may point outside the repository.
stage=$(mktemp -d "$out/vault.XXXXXX")
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/test/conformance"
cp "$out/femu_cli" "$out/h2spec" "$stage/"
cp test/conformance/h2spec_run.sh "$stage/test/conformance/"
sbx vault --cwd "$(cd "$stage" && pwd)" --cpus 4 --memory 4G -- sh -c \
  "FEMU_CLI=./femu_cli H2SPEC=./h2spec H2SPEC_JUNIT=/tmp/h2spec.xml sh test/conformance/h2spec_run.sh; rc=\$?;
   echo '--- junit ---'; cat /tmp/h2spec.xml; exit \$rc" > "$out/vault.txt" 2> "$out/vault.err" || { tail -30 "$out/vault.txt" "$out/vault.err"; exit 1; }
sed -n '/^--- junit ---$/,$p' "$out/vault.txt" | sed 1d > "$out/junit.xml"
sed '/^--- junit ---$/,$d' "$out/vault.txt" > "$out/report.txt"
grep -E 'tests, ' "$out/report.txt" | tail -1
python3 -B test/conformance/check_h2spec.py "$out/junit.xml" test/conformance/h2spec_known_failures.json
