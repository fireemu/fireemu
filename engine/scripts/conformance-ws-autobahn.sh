#!/bin/sh
# Runs the Autobahn TestSuite (crossbario/autobahn-testsuite:25.10.1, sections 1-7, 9 and 10;
# 301 cases) against a minimal RFC 6455 echo server built directly on native/wire/femu_ws.c
# inside a disposable Apple Container microVM (`sbx vault`).
#
# crossbario/autobahn-testsuite ships a linux/amd64 image with Python 2.7 + Twisted 19.10.0,
# so we cross-compile test/conformance/ws_autobahn_server.c as a static x86_64-linux-musl
# binary via `zig cc` and run both inside `sbx vault --image crossbario/autobahn-testsuite:25.10.1`.
# Needs: zig, sbx. Usage: sh scripts/conformance-ws-autobahn.sh
set -eu
cd "$(dirname "$0")/.."
for tool in zig sbx; do
  command -v "$tool" >/dev/null || { echo "conformance-ws-autobahn: $tool not found" >&2; exit 2; }
done

IMAGE="${AUTOBAHN_IMAGE:-crossbario/autobahn-testsuite:25.10.1}"
out=build/ws-autobahn-linux
mkdir -p "$out"

zig cc -target x86_64-linux-musl -std=c11 -O2 -Wall -Wextra -Werror -static \
  -Inative/runtime -Inative/base -Inative/json -Inative/json/generated \
  -Inative/crypto -Inative/crypto/generated -Inative/wire -Inative/wire/generated \
  test/conformance/ws_autobahn_server.c \
  native/wire/femu_ws.c native/wire/generated/FemuWsSpec.c \
  native/base/femu_utf8.c native/base/femu_arena.c native/base/femu_dec2flt.c \
  native/json/femu_json.c native/json/generated/FemuJsonEscape.c \
  native/crypto/femu_crypto.c native/crypto/femu_pwhash.c native/crypto/generated/FemuCrypto.c \
  -lm -o "$out/ws_autobahn_server"

rm -f "$out/index.json" "$out/vault.txt" "$out/vault.err"
stage=$(mktemp -d "$out/vault.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cp "$out/ws_autobahn_server" "$stage/"
cat > "$stage/fuzzingclient.json" <<'EOF'
{
  "outdir": "/tmp/autobahn-reports",
  "servers": [
    {
      "agent": "fireemu-fstar-ws",
      "url": "ws://127.0.0.1:9001"
    }
  ],
  "cases": ["1.*", "2.*", "3.*", "4.*", "5.*", "6.*", "7.*", "9.*", "10.*"],
  "exclude-cases": [],
  "exclude-agent-cases": {}
}
EOF
cat > "$stage/run.sh" <<'EOF'
#!/bin/sh
set -eu
./ws_autobahn_server 9001 >/tmp/srv.log 2>&1 &
spid=$!
trap 'kill "$spid" 2>/dev/null || true; wait "$spid" 2>/dev/null || true' EXIT
i=0
while [ "$i" -lt 100 ]; do
  if grep -q '^READY 9001$' /tmp/srv.log 2>/dev/null; then
    break
  fi
  sleep 0.1
  i=$((i + 1))
done
grep -q '^READY 9001$' /tmp/srv.log || { cat /tmp/srv.log >&2; exit 1; }
wstest -m fuzzingclient -s fuzzingclient.json >/tmp/wstest.log 2>&1
echo "--- index.json ---"
cat /tmp/autobahn-reports/index.json
EOF

sbx vault --image "$IMAGE" --cwd "$(cd "$stage" && pwd)" --cpus 4 --memory 4G -- sh run.sh \
  > "$out/vault.txt" 2> "$out/vault.err" || { tail -30 "$out/vault.txt" "$out/vault.err"; exit 1; }

sed -n '/^--- index.json ---$/,$p' "$out/vault.txt" | sed 1d > "$out/index.json"
python3 -B test/conformance/check_ws_autobahn.py "$out/index.json" test/conformance/ws_autobahn_known_differences.json
