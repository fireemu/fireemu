#!/bin/sh
# Verify that no extra randomness sources have been added. Server randomness must all come from
# femu_crypto_random_bytes (the OS CSPRNG). Calls to arc4random, /dev/urandom, getrandom, getentropy, rand(),
# or random() are allowed only in native/crypto/femu_crypto.c and the Windows shim (native/os/).
set -eu
cd "$(dirname "$0")/.."
hits=$(grep -rnE 'arc4random|/dev/urandom|getrandom\(|getentropy\(|(^|[^_a-zA-Z0-9>.])s?rand(om)?\(' native \
  --include='*.c' --include='*.h' | grep -vE '^native/crypto/femu_crypto\.(c|h):|^native/os/' || true)
if [ -n "$hits" ]; then
  echo "check-random-sources: found randomness outside femu_crypto_random_bytes:" >&2
  echo "$hits" >&2
  exit 1
fi
echo "check-random-sources: all randomness comes from femu_crypto_random_bytes"
