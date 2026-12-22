"""Render the Hosting MIME table to stdout or verify the checked-in bytes."""
import argparse
import os
import re
import sys
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check", action="store_true")
args = parser.parse_args()
repo = Path(os.environ.get("FEMU_REFERENCE_REPO", Path.home() / "work/firebase-emulator"))
source = repo / "crates/fireemu/src/hosting/content_types.rs"
target = Path(__file__).resolve().parents[1] / "native/hosting/content_types.inc"
# Preserve the historical generation label. The current validation revision lives in oracle_sources.json.
lines = ["/* Generated from Fireemu 0.79.3 hosting/content_types.rs (mime-types 2.1.35). */"]
body = source.read_text().split(" = &[\n", 1)[1].split("\n];", 1)[0]
for row in body.splitlines():
    match = re.fullmatch(r'    \(("[^"]+", "[^"]+", (?:true|false))\),', row)
    if not match:
        raise SystemExit("Unexpected Hosting content type syntax")
    lines.append("  {" + match[1] + "},")
output = ("\n".join(lines) + "\n").encode()
if args.check:
    if target.read_bytes() != output:
        raise SystemExit(f"{target} differs from {source}")
    print(f"Hosting: {len(lines)-1} cases, 0 differences")
else:
    sys.stdout.buffer.write(output)
