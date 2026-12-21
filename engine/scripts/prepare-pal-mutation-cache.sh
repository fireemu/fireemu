#!/bin/sh
# Prepare a fresh cache of common PAL support modules for generated Pulse mutation campaigns.
set -eu
cd "$(dirname "$0")/.."
pulse=${PAL_ROOT:-"$HOME/.local/share/toolchains/pal"}/pulse
fstar=${FSTAR_EXE:-fstar.exe}
test -d "$pulse" || { echo "Missing PAL support library at $pulse" >&2; exit 1; }
pulse=$(cd "$pulse" && pwd)
fstar=$(command -v "$fstar") || { echo "F* executable not found" >&2; exit 1; }
case "$fstar" in /*) ;; *) fstar=$PWD/$fstar ;; esac
mkdir -p build
out=$(mktemp -d "$PWD/build/pal-mutation.XXXXXXXX")
cd "$out"
mkdir cache
# Only library roots belong here. Each target kernel must still be verified separately.
set --
for root in Palow.Alloc.fsti Palow.Empty.fst Palow.Expose.fsti Palow.FnPtr.fsti Palow.Local.fst Palow.Unaligned.fst Palow.Word.fst UInt64.fst; do
  set -- "$@" "$pulse/Pulse.Lib.C.$root"
done
"$fstar" --cache_checked_modules --cache_dir cache --include "$pulse" --warn_error -321 \
  --dep full "$@" --output_deps_to graph.mk >&2
for source do
  shift
  set -- "$@" "cache/${source##*/}.checked"
done
export FEMU_SUPPORT_FSTAR="$fstar" FEMU_SUPPORT_PULSE="$pulse"
cat > compile.mk <<'MAKE'
include graph.mk
cache/%.checked:
	@"$$FEMU_SUPPORT_FSTAR" --cache_checked_modules --cache_dir cache --include "$$FEMU_SUPPORT_PULSE" --report_assumes error --z3rlimit 40 --warn_error -241-247-271-288 "$<"
	@test -s "$@"
MAKE
make -f compile.mk -j"${FEMU_VERIFY_JOBS:-3}" "$@" >&2
for target do test -s "$target"; done
printf '%s\n' "$out/cache"
