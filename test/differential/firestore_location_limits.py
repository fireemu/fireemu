#!/usr/bin/env python3
"""Compare firestore.location validation (UTF-8 whitespace/control boundaries) and config show against Rust 0.79.3."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/firestore-location-limits.tsv"


def check_errors(native, reference, root):
    cases = [
        ("empty", ""),
        ("space", "us central1"),
        ("tab", "nam5\t"),
        ("newline", "nam5\n"),
        ("ctrl", "nam5\x00"),
        ("del", "nam5\x7f"),
        ("nbsp", "nam5\u00a0x"),
        ("em_space", "nam5\u2003x"),
        ("nnbsp", "nam5\u202fx"),
        ("ideographic_space", "nam5\u3000x"),
        ("c1_ctrl", "nam5\u0085x"),
        ("c1_9f", "nam5\u009fx"),
        ("num", 123),
        ("bool", True),
        ("null", None),
    ]
    for name, loc in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "firestore": {"location": loc}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {"schemaVersion": 1, "profile": row["Profile"]}
    if row["Location"] == "eur3":
        cfg["firestore"] = {"location": "eur3"}
    elif row["Location"] == "opaque_escape":
        cfg["firestore"] = {"location": 'custom-"region"\\1:v2'}
    elif row["Location"] == "zwsp_bom":
        cfg["firestore"] = {"location": "nam5\u200b\ufeff"}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))
    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    return next((r["value"], r["source"]) for r in json.loads(show.stdout) if r["key"] == "firestore.location")


def main():
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="fs-loc-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"firestore.location (15 error cases) and {len(rows)} PICT rows matched Rust")


if __name__ == "__main__":
    main()
