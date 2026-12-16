#!/bin/sh
# Run make targets of this checkout on the Linux machine (ssh name: ubuntu), which has its own local ports and cores.
# The Mac runs one port-heavy check at a time, so a lane's differential runs otherwise queue behind the milestone run.
#
# Usage: sh scripts/run-checks-remote.sh [-o LOG] TARGET...       for example: diff-test, or -k diff-test-public-rest
#   - The tracked and untracked files of the checkout, without build/ and ignored files, go to
#     ~/work/femu-offload/checks/<checkout name>. Objects stay there, so a later run compiles only what changed.
#   - The reference is ~/work/femu-offload/ref/<FEMU_REMOTE_REF, default v0.80.2>/{src,target}. See README.md.
#   - Daytime only, as the user decided: the same hours and the same daily permission file as run-mutation-remote.sh.
#     Exit 75 means that the machine may not be used now or does not answer; run the check here instead.
#   - Everything runs in one systemd scope with a memory limit (FEMU_REMOTE_MEM, default 32G) and no swap. The scope
#     ends at FEMU_REMOTE_UNTIL at the latest, together with every server that a test left behind.
#   - Rust oracles build with the toolchain that the reference pins: its character tables differ between releases.
# A pass on Linux does not replace the macOS milestone run before a merge.
set -eu
cd "$(dirname "$0")/.."
host=${FEMU_REMOTE_HOST:-ubuntu}
from=${FEMU_REMOTE_FROM:-9}
until_h=${FEMU_REMOTE_UNTIL:-20}
min_left=${FEMU_REMOTE_MIN_MINUTES:-30}
mem=${FEMU_REMOTE_MEM:-32G}
ref=${FEMU_REMOTE_REF:-v0.80.2}
ok_file=${FEMU_REMOTE_OK_FILE:-/private/tmp/femu-ubuntu-ok}
log=build/remote-checks.log
if [ "${1:-}" = -o ]; then
  [ "$#" -ge 2 ] || { echo "run-checks-remote: -o needs a file" >&2; exit 2; }
  log=$2
  shift 2
fi
[ "$#" -gt 0 ] || { echo "run-checks-remote: name at least one make target" >&2; exit 2; }
name=$(basename "$(pwd)")
for word in "$name" "$ref" "$mem" "$@"; do
  case "$word" in
    ''|*[!A-Za-z0-9._=/-]*) echo "run-checks-remote: unsupported word: $word" >&2; exit 2 ;;
  esac
done

hour=$(date +%H)
minute=$(date +%M)
left=$(( (until_h - ${hour#0}) * 60 - ${minute#0} ))
if [ "${hour#0}" -lt "$from" ] || [ "$left" -lt "$min_left" ]; then
  echo "run-checks-remote: the machine may be used from ${from}:00 to ${until_h}:00, with ${min_left} minutes left" >&2
  exit 75
fi
if [ "$(cat "$ok_file" 2>/dev/null)" != "$(date -Idate)" ]; then
  echo "run-checks-remote: no permission for today in $ok_file" >&2
  exit 75
fi
tree=work/femu-offload/checks/$name
if ! ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$host" "mkdir -p '$tree/build'"; then
  echo "run-checks-remote: no connection to $host" >&2
  exit 75
fi
# Compare content, not times: a file copied with the Mac's time can look older than the objects there.
rsync -rlpD --checksum --delete --exclude=/build/ --exclude=/docs.local/ --exclude=/.git --filter=':- .gitignore' \
  ./ "$host:$tree/"

mkdir -p "$(dirname "$log")"
echo "run-checks-remote: make $* in $host:$tree (reference $ref, $mem, at most $left minutes); log: $log" >&2
status=0
ssh -n -o BatchMode=yes "$host" "umask 022 && cd '$tree' && base=\$HOME/work/femu-offload && \
  export FEMU_REFERENCE_REPO=\$base/ref/$ref/src FEMU_FIREEMU_REFERENCE=\$base/ref/$ref/target/debug/fireemu && \
  export PATH=\$HOME/.volta/tools/image/node/24.15.0/bin:\$HOME/.local/bin:\$PATH && \
  export RUSTUP_TOOLCHAIN=\$(sed -n 's/^channel = \"\(.*\)\"\$/\1/p' \$FEMU_REFERENCE_REPO/rust-toolchain.toml) && \
  exec systemd-run --user --scope -q -p MemoryMax=$mem -p MemorySwapMax=0 -p RuntimeMaxSec=$((left * 60)) \
    flock -n -E 75 build/.remote-checks.lock make $*" >"$log" 2>&1 || status=$?
tail -n 5 "$log" | cut -c1-300
echo "run-checks-remote: exit $status" >&2
exit "$status"
