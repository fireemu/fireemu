import argparse
import csv
import json
import pathlib
import subprocess
import tempfile


KEYS = {"storage.buckets", "storage.defaultBucket"}


def show(binary, config):
    rows = json.loads(subprocess.check_output(
        [binary.resolve(), "config", "show", "--only", "storage", "--config", config, "--json"],
        text=True, timeout=5,
    ))
    selected = [row for row in rows if row["key"] in KEYS]
    assert [row["key"] for row in selected] == sorted(KEYS), (binary, selected)
    return {row["key"]: row for row in selected}


def main():
    parser = argparse.ArgumentParser(description="Compare public Storage bucket configuration metadata.")
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()

    root = pathlib.Path(__file__).resolve().parents[2]
    with (root / "verification/pict/config-show-storage-buckets.tsv").open(newline="") as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as directory:
        config = pathlib.Path(directory) / "fireemu.json"
        for case in cases:
            default_bucket = case["DefaultBucket"]
            buckets = case["Buckets"]
            storage = {}
            if default_bucket != "omitted":
                storage["defaultBucket"] = default_bucket
            if buckets != "omitted":
                storage["buckets"] = [] if buckets == "empty" else ["zebra-bucket", "alpha-bucket", "zebra-bucket"]
            profile = case["Profile"]
            config.write_text(json.dumps({
                "schemaVersion": 1,
                "profile": "strict" if profile == "exact" else profile,
                "productionExact": profile == "exact",
                "storage": storage,
            }))
            reference = show(args.reference, config)
            native = show(args.native, config)
            assert native == reference, (case, native, reference)
            assert native["storage.defaultBucket"]["value"] == storage.get("defaultBucket", "both"), case
            assert native["storage.buckets"]["value"] == list(dict.fromkeys(storage.get("buckets", []))), case
    print(f"{len(cases)} Storage configuration cases match")


if __name__ == "__main__":
    main()
