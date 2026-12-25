"""Detect drift in the Rust excerpts used by standalone conformance oracles.

Ranges are one-based, inclusive and retain line endings. Pin both sides because
some adapters change imports, visibility or return types. Recheck these edits
against the named revision before replacing either digest. No Git access is needed.
"""
import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "tools/conformance-oracle/src"
MANIFEST = Path(__file__).with_name("oracle_sources.json")


def digest(path, ranges):
    lines = path.read_bytes().splitlines(keepends=True)
    h = hashlib.sha256()
    for span in ranges.split(","):
        first, last = map(int, span.split("-"))
        if not 1 <= first <= last <= len(lines):
            raise ValueError(f"{path}: invalid range {span} ({len(lines)} lines)")
        h.update(b"".join(lines[first - 1:last]))
    return h.hexdigest()


def main():
    reference = Path(os.environ.get("FEMU_REFERENCE_REPO", Path.home() / "work/firebase-emulator"))
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    upstream = {entry["oracle"] for entry in manifest["sources"].values()}
    upstream.update(entry["oracle"] for entry in manifest["additional_sources"].values())
    if not upstream or upstream != set(manifest["copies"]):
        raise SystemExit("Every copied oracle must have an upstream source and a local digest")
    errors = []
    for base, group in [(reference / "crates", "sources"), (reference / "crates", "additional_sources"), (ORACLE, "copies")]:
        for path, entry in manifest[group].items():
            try:
                if digest(base / path, entry["lines"]) != entry["sha256"]:
                    errors.append(f"{path}:{entry['lines']} changed ({group})")
            except (OSError, ValueError) as error:
                errors.append(str(error))
    for path in ORACLE.glob("core_*.rs"):
        if path.name not in manifest["copies"]:
            errors.append(f"Missing provenance for {path.name}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"fireemu {manifest['revision']}: {len(manifest['sources'])} source files and "
          f"{len(manifest['copies'])} oracle excerpts checked, 0 changes")


if __name__ == "__main__":
    main()
