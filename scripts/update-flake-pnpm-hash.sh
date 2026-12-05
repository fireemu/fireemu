#!/usr/bin/env bash
set -euo pipefail

# Refreshes flake.nix's pnpmLockSha256 stamp and fetchPnpmDeps SRI hash whenever
# ui/pnpm-lock.yaml changes. Requires `nix` on PATH.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if ! command -v nix >/dev/null 2>&1; then
  echo "error: nix is required to compute the new fetchPnpmDeps hash" >&2
  exit 1
fi

lock_sha="$(shasum -a 256 ui/pnpm-lock.yaml | awk '{print $1}')"
python3 - "$lock_sha" <<'PY'
import pathlib, re, sys
lock_sha = sys.argv[1]
p = pathlib.Path("flake.nix")
text = p.read_text()
text, n = re.subn(r'pnpmLockSha256\s*=\s*"[0-9a-f]{64}";', f'pnpmLockSha256 = "{lock_sha}";', text, count=1)
if n != 1:
    sys.exit("error: could not find pnpmLockSha256 binding in flake.nix")
text, m = re.subn(r'hash\s*=\s*"sha256-[^"]+";', 'hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";', text, count=1)
if m != 1:
    sys.exit("error: could not find fetchPnpmDeps hash in flake.nix")
p.write_text(text)
PY

set +e
output="$(nix build .#fireemu-ui --no-link 2>&1)"
status=$?
set -e

if [ "$status" -eq 0 ]; then
  echo "flake.nix hash already valid"
  exit 0
fi

got_hash="$(printf '%s\n' "$output" | sed -n 's/.*got:[[:space:]]*\(sha256-[A-Za-z0-9+\/=]*\).*/\1/p' | head -n 1)"
if [ -z "$got_hash" ]; then
  echo "$output" >&2
  echo "error: failed to parse expected SRI hash from nix build output" >&2
  exit 1
fi

python3 - "$got_hash" <<'PY'
import pathlib, re, sys
got_hash = sys.argv[1]
p = pathlib.Path("flake.nix")
text = p.read_text()
text, m = re.subn(r'hash\s*=\s*"sha256-[^"]+";', f'hash = "{got_hash}";', text, count=1)
if m != 1:
    sys.exit("error: could not replace fetchPnpmDeps hash in flake.nix")
p.write_text(text)
PY

nix build .#fireemu-ui --no-link
ruby scripts/flake-contract.rb
echo "Updated flake.nix: pnpmLockSha256=$lock_sha hash=$got_hash"
