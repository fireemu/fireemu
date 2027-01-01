#!/usr/bin/env bash
set -euo pipefail
engine=$(cd "$(dirname "$0")/../engine" && pwd)
platform='' version='' ref='' ui='' out='' jobs=''
fail() { echo "build-engine: $*" >&2; exit 1; }
while (($#)); do
  [[ -n ${2:-} ]] || fail "missing value for $1"
  case "$1" in
    --platform) platform=$2 ;;
    --version) version=$2 ;;
    --schema-ref) ref=$2 ;;
    --ui-dist) ui=$2 ;;
    --out) out=$2 ;;
    --jobs) jobs=$2 ;;
    *) fail "unknown option $1" ;;
  esac
  shift 2
done
[[ -n $out ]] || fail "--out is required"
jobs=${jobs:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)}
[[ $jobs =~ ^[1-9][0-9]*$ ]] || fail "invalid job count"
if [[ -z $platform ]]; then
  case $(uname -s) in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    MINGW*|MSYS*|CYGWIN*) os=win32 ;;
    *) fail "unsupported host" ;;
  esac
  case $(uname -m) in
    arm64|aarch64) arch=arm64 ;;
    x86_64|amd64) arch=x64 ;;
    *) fail "unsupported architecture" ;;
  esac
  platform=$os-$arch
fi
unwind="-fno-asynchronous-unwind-tables -fno-unwind-tables"
flags="-DFEMU_RELEASE_CLI=1 $unwind -std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror -g0 -ffile-prefix-map=$engine=/src"
[[ $version =~ ^[0-9A-Za-z.+-]*$ && $ref =~ ^[0-9A-Za-z._/+-]*$ ]] || fail "invalid version or schema ref"
if [[ $version ]]; then flags+=" -DFEMU_VERSION=\\\"$version\\\""; fi
if [[ $ref ]]; then flags+=" -DFEMU_SCHEMA_REF=\\\"$ref\\\""; fi
if [[ $ui ]]; then
  commit=${GITHUB_SHA:-$(git -C "$engine" rev-parse HEAD 2>/dev/null || printf '%040d' 0)}
  bundle=$engine/native/ui/generated/femu_ui_bundle.c
  python3 "$engine/scripts/gen-ui-bundle.py" "$ui" "$commit" > "$bundle.tmp"
  mv "$bundle.tmp" "$bundle"
fi

build_zlib() (
  mkdir -p "$zlib"
  cd "$zlib"
  archive="zlib-1.3.1.tar.gz"
  if [[ ! -f $archive ]]; then
    curl -fsSL --retry 3 "https://github.com/madler/zlib/releases/download/v1.3.1/$archive" -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
  fi
  echo "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23  $archive" | sha256sum -c -
  tar -xzf "$archive" --strip-components=1
  sources=(adler32 crc32 deflate infback inffast inflate inftrees trees zutil compress uncompr gzclose gzlib gzread gzwrite)
  "$cc" $unwind -ffunction-sections -fdata-sections -O2 -g0 -DHAVE_UNISTD_H -DHAVE_STDARG_H "-ffile-prefix-map=$zlib=/zlib" -c "${sources[@]/%/.c}"
  rm -f libz.a
  ar rcsD libz.a "${sources[@]/%/.o}"
)

build_mimalloc() (
  mkdir -p "$mimalloc"
  cd "$mimalloc"
  archive="mimalloc-3.7.3.tar.gz"
  if [[ ! -f $archive ]]; then
    curl -fsSL --retry 3 "https://github.com/microsoft/mimalloc/archive/refs/tags/v3.7.3.tar.gz" -o "$archive.tmp"
    mv "$archive.tmp" "$archive"
  fi
  echo "c588f4c202a6e009258125f163b4964a435aa2c9abc0f158de2a7c8d2682e684  $archive" | sha256sum -c -
  tar -xzf "$archive" --strip-components=1
  rm -f mimalloc.o
  "$cc" $unwind -ffunction-sections -fdata-sections -O3 -g0 -DNDEBUG -DMI_NO_THP=1 -DMI_DEFAULT_ALLOW_THP=1 -DMI_LIBC_MUSL=1 -DMI_MALLOC_OVERRIDE=1 -DMI_USE_ENVIRON=0 -fno-builtin-malloc -pthread -Iinclude "-ffile-prefix-map=$mimalloc=/mimalloc" "-fdebug-prefix-map=$mimalloc=/mimalloc" -c src/static.c -o mimalloc.o
)

target=build/femu_cli
zlib=$engine/build/zlib-1.3.1-$platform
mimalloc=$engine/build/mimalloc-3.7.3-$platform
case "$platform" in
  darwin-arm64|darwin-x64)
    arch=${platform#darwin-}
    flags+=" -arch ${arch/x64/x86_64} -mmacosx-version-min=13.0"
    args=(CC=/usr/bin/clang "LDFLAGS=-lm -pthread" LDLIBS=-lz) ;;
  linux-x64|linux-arm64)
    cc=musl-gcc
    case "$platform:$(uname -m)" in
      linux-x64:x86_64|linux-arm64:aarch64|linux-arm64:arm64) ;;
      *) fail "use a native Linux runner" ;;
    esac
    build_zlib
    build_mimalloc
    flags+=" -fdebug-prefix-map=$engine=/src -I$zlib"
    args=("CC=$cc" "LDFLAGS=-static -Wl,--build-id=none -L$zlib -lm -pthread" "LDLIBS=$mimalloc/mimalloc.o -lz") ;;
  win32-x64)
    flags+=" -D__USE_MINGW_ANSI_STDIO=1"
    cc=gcc
    if command -v x86_64-w64-mingw32-gcc >/dev/null; then cc=x86_64-w64-mingw32-gcc; fi
    [[ $("$cc" -dumpmachine) == x86_64*mingw* ]] || fail "MinGW64 required"
    build_zlib
    target+=.exe
    args=("WIN_CC=$cc" "WIN_ZLIB_CPPFLAGS=-I$zlib" "WIN_ZLIB_LIBS=$zlib/libz.a" "WIN_LDFLAGS=-static -Wl,--no-insert-timestamp") ;;
  *) fail "unsupported platform $platform" ;;
esac
# Always recompile because make does not track changes to command-line defines.
make -C "$engine" -B -j "$jobs" "$target" FEMU_RELEASE_CLI=1 "OBJ_ROOT=build/obj/$platform" "CFLAGS=$flags" "${args[@]}"
binary=$engine/$target
nm_tool=nm
if [[ $platform == win32-x64 ]] && command -v x86_64-w64-mingw32-nm >/dev/null; then nm_tool=x86_64-w64-mingw32-nm; fi
symbols=$("$nm_tool" "$binary")
[[ $symbols == *main* ]] || fail "expected symbols missing before strip"
[[ $symbols != *cmd_diff_btree* && $symbols != *femu_ps_diff_main* ]] || fail "internal CLI command linked"
unset symbols
if [[ $platform == linux-* ]]; then
  headers=$(readelf -l "$binary")
  dynamic=$(readelf -d "$binary")
  [[ $headers != *INTERP* && $dynamic != *NEEDED* ]] || fail "dynamic linkage detected"
  read -r mi_addr ma_addr < <(readelf -sW "$binary" | awk '$8 == "mi_malloc" { mi = $2 } $8 == "malloc" { ma = $2 } END { print mi, ma }')
  [[ -n ${mi_addr:-} && $mi_addr == "${ma_addr:-}" ]] || fail "mimalloc override missing from static binary"
fi
mkdir -p "$(dirname "$out")"
if [[ ! $binary -ef $out ]]; then cp "$binary" "$out"; fi
if [[ $platform != win32-* ]]; then chmod 0755 "$out"; fi
case "$platform" in
  darwin-*) /usr/bin/strip "$out" ;;
  win32-*) "$("$cc" -print-prog-name=strip)" --strip-all --preserve-dates "$out" ;;
  linux-*) strip --strip-all "$out" ;;
esac
