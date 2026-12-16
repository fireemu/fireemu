"""Check all product data, including historical captures with no original commit metadata."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REF = Path(os.environ.get("FEMU_REFERENCE_REPO", Path.home() / "work/firebase-emulator"))
MANIFEST = Path(__file__).with_name("oracle_sources.json")


def fingerprint():
    # A source change requires reviewing the captures even when the release number is unchanged.
    h = hashlib.sha256()
    files = [REF / "Cargo.lock"]
    for crate in ("core-database", "adapter-database", "core-pubsub", "adapter-pubsub"):
        files.extend((REF / "crates" / ("fireemu-" + crate) / "src").rglob("*.rs"))
    files.extend((REF / "conformance/src/fs-rules-v1").rglob("*.mjs"))
    for path in sorted(files):
        h.update(path.relative_to(REF).as_posix().encode() + b"\0")
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def main():
    manifest = json.loads(MANIFEST.read_text())
    data = manifest["data"]
    if data["review_revision"] != manifest["revision"] or fingerprint() != data["reference_sha256"]:
        raise SystemExit("Reference changed. Recheck captures before updating their review revision.")
    paths = {str(p.relative_to(ROOT)) for p in (ROOT / "test/data").glob("*/*") if p.is_file()}
    if paths != set(data["files"]):
        raise SystemExit(f"Data inventory mismatch: {sorted(paths ^ set(data['files']))}")
    for path, entry in data["files"].items():
        content = (ROOT / path).read_bytes()
        if hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise SystemExit(f"Changed data: {path}")
        if "source" in entry and (REF / entry["source"]).read_bytes() != content:
            raise SystemExit(f"Stale copy: {path}")
    chars = "test/data/rtdb/java21-chars.txt"
    generators = [
        ("gen_load_records", REF, "test/data/rtdb/rules-load-records.tsv"),
        ("gen_eval_records", REF, "test/data/rtdb/rules-eval-records.tsv"),
        ("gen_java_case", REF / "crates/fireemu-core-database/src/rules/regex_admission/java21_case.rs",
         "native/rtdb/femu_rtdb_rules_java_case.h"),
        ("gen_java_chars", chars, "native/rtdb/femu_rtdb_rules_java_chars.h"),
        ("gen_string_case", chars, "native/rtdb/femu_rtdb_rules_string_case.h"),
    ]
    for script, source, target in generators:
        generated = subprocess.check_output([sys.executable, "-B", f"verification/rtdb-rules/{script}.py", source], cwd=ROOT)
        if generated != (ROOT / target).read_bytes():
            raise SystemExit(f"Stale generated file: {target}")
    print(f"{len(paths)} data files and {len(generators)} regeneration checks passed")


if __name__ == "__main__":
    main()
