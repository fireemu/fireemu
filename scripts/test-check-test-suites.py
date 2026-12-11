#!/usr/bin/env python3
"""Exercise the suite manifest checker with isolated synthetic listings."""
import csv
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def check(binary, manifest, multiple, expected, diagnostic=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "scripts").mkdir()
        (root / "test/suites").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/check-test-suites.sh", root / "scripts")
        fake = root / "fake-binary"
        fake.write_text("#!/bin/sh\nprintf '%s\\n' " + " ".join("'" + s + "'" for s in binary) + "\n")
        fake.chmod(0o755)
        entries = ["  " + name + " # comment\n" for name in manifest]
        split = 1 if multiple else len(entries)
        (root / "test/suites/a.suite").write_text("# comment\n" + "".join(entries[:split]))
        if multiple:
            (root / "test/suites/b.suite").write_text("\n" + "".join(entries[split:]))
        result = subprocess.run(["sh", str(root / "scripts/check-test-suites.sh"), str(fake)], capture_output=True, text=True)
        assert (result.returncode == 0) == expected, (binary, manifest, result.stdout, result.stderr)
        if diagnostic:
            assert diagnostic in result.stderr, result.stderr


def main():
    with (ROOT / "verification/pict/suite-set-equality.tsv").open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            binary = ["alpha", "beta"]
            manifest = ["alpha", "beta"]
            if row["Binary"] == "Missing": binary.remove("beta")
            if row["Binary"] == "Duplicate": binary.append("alpha")
            if row["Manifest"] == "Unknown": manifest.append("extra")
            if row["Manifest"] == "Missing": manifest.remove("beta")
            check(binary, manifest, row["Format"] == "Multiple", binary == manifest and len(set(binary)) == len(binary))
    check(["alpha"], ["alpha", "ghost"], False, False, "ghost")
    check(["alpha", "beta"], ["alpha"], False, False, "beta")
    check(["alpha"], ["alpha", "alpha"], True, False, "alpha")
    check(["alpha", "alpha"], ["alpha"], False, False, "alpha")
    check([], ["alpha"], False, False)
    print("suite checker synthetic cases passed")


if __name__ == "__main__":
    main()
