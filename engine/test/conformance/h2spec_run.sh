#!/bin/sh
# Runs h2spec (RFC 7540/9113 and RFC 7541 conformance for HTTP/2 servers) against the Firestore listener, which
# speaks HTTP/2 with prior knowledge (h2c). h2spec is third-party code: scripts/conformance-h2spec.sh builds both
# binaries for Linux and runs this inside the disposable VM. Prints h2spec's report; the JUnit report goes to
# $H2SPEC_JUNIT when set. Fails only when the server cannot start or does not survive the run.
set -eu
cd "$(dirname "$0")/../.."
cli=${FEMU_CLI:-build/femu_cli}
work=$(mktemp -d)
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$work"' EXIT
printf '{"schemaVersion": 1}\n' > "$work/fireemu.json"
"$cli" up --only firestore --project demo-h2spec --http-port 0 --firestore-port 0 \
  --ready-file "$work/ready" --config "$work/fireemu.json" > "$work/server.log" 2>&1 &
pid=$!
i=0
while [ ! -s "$work/ready" ]; do
  kill -0 "$pid" 2>/dev/null || { cat "$work/server.log"; exit 1; }
  i=$((i + 1)); [ "$i" -lt 500 ] || { echo "server did not start" >&2; exit 1; }
  sleep 0.02
done
hostport=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["environment"]["FIRESTORE_EMULATOR_HOST"])' "$work/ready")
set -- -h "${hostport%:*}" -p "${hostport##*:}" -o 5 --strict
[ -n "${H2SPEC_JUNIT:-}" ] && set -- "$@" -j "$H2SPEC_JUNIT"
${H2SPEC:-h2spec} "$@" || true
kill -0 "$pid" 2>/dev/null || { echo "server exited during h2spec" >&2; cat "$work/server.log"; exit 1; }
