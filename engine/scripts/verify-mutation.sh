#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

tmfstar=${TMFSTAR_EXE:-$(command -v targeted-mutation-fstar 2>/dev/null || echo /Users/tk/work/targeted-mutation-pulse/build/targeted-mutation-fstar)}
tmtc=${TMTC_EXE:-$(command -v tmtc 2>/dev/null || echo "$HOME/.local/bin/tmtc")}

if [ ! -x "$tmfstar" ]; then
  echo "targeted-mutation-fstar not found at $tmfstar" >&2
  exit 1
fi
if [ ! -x "$tmtc" ]; then
  echo "tmtc not found at $tmtc" >&2
  exit 1
fi

echo "[tmt-fstar] Running targeted mutation testing on proof/fstar ..."
"$tmfstar" analyze --markdown-summary proof/fstar

echo "[tmt-c] Running targeted mutation testing on native C kernels ..."
TMTC_EXE="$tmtc" sh scripts/run-mutation.sh --markdown-summary
