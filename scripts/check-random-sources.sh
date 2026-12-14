#!/bin/sh
# 乱数源の写しが増えていないことを確かめる。サーバの乱数はすべてfemu_crypto_random_bytes（OSのCSPRNG）から取る。
# arc4random・/dev/urandom・getrandom・getentropy・rand()・random()を呼ぶのは native/crypto/femu_crypto.c と
# Windowsの互換層（native/os/）だけに限る。
set -eu
cd "$(dirname "$0")/.."
hits=$(grep -rnE 'arc4random|/dev/urandom|getrandom\(|getentropy\(|(^|[^_a-zA-Z0-9>.])s?rand(om)?\(' native \
  --include='*.c' --include='*.h' | grep -vE '^native/crypto/femu_crypto\.(c|h):|^native/os/' || true)
if [ -n "$hits" ]; then
  echo "check-random-sources: femu_crypto_random_bytes 以外で乱数を作っている箇所がある:" >&2
  echo "$hits" >&2
  exit 1
fi
echo "check-random-sources: 乱数はすべてfemu_crypto_random_bytesから取っている"
