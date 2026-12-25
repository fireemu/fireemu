"""Compare seeded Functions message IDs after empty, rejected and successful batches."""

import csv
import json
import subprocess
from pathlib import Path
import sys
import tempfile

from functions_json_publish import FIXTURE
from functions_retry_idle import ROOT, SESSION, call, sample

SEEDS = {"zero": 0, "ordinary": 42, "high": 2**63, "max": 2**64 - 1}


def observe(info, root, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    results = []
    for row in rows:
        initial = {"empty": [], "invalid": [{}, False], "accepted": [{}, {}]}[row["First"]]
        for messages in (initial, [{}] * (1 if row["Count"] == "one" else 5)):
            code, _, reply = call(control, SESSION + "/pubsub/topics/sample:publish", info["controlToken"],
                                  method="POST", payload={"messages": messages})
            if False in messages:
                assert code == 400
            else:
                assert code == 200 and len(reply["messageIds"]) == len(messages)
                results.extend(reply["messageIds"])
    assert len(set(results)) == len(results)
    return results


def settings(binary, path):
    result = subprocess.run([binary, "config", "show", "--config", path, "--json"], capture_output=True)
    if result.returncode:
        return result.returncode, result.stderr
    return next(row for row in json.loads(result.stdout) if row["key"] == "daemon.seed")


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with (ROOT / "verification/pict/functions-publish-ids.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "settings.json"
        for value in [*SEEDS.values(), -1, 2**64, None, False, 1.0, "42", "missing"]:
            daemon = {} if value == "missing" else {"seed": value}
            path.write_text(json.dumps({"schemaVersion": 1, "daemon": daemon}))
            assert settings(native, path) == settings(reference, path), value
        for seed, value in SEEDS.items():
            for profile in ("strict", "emulator"):
                root = Path(folder) / seed / profile
                rows = [r for r in table if r["Seed"] == seed and r["Profile"] == profile]
                assert rows
                expected = sample(reference, True, sdk, root / "rust", profile, rows, FIXTURE, observe, value)
                actual = sample(native, False, sdk, root / "native", profile, rows, FIXTURE, observe, value)
                if expected != actual:
                    differences.append((seed, profile, expected[:2], actual[:2]))
        assert not differences, differences
        first = [sample(native, False, sdk, Path(folder) / str(i), "strict", table[:1], FIXTURE, observe)[0]
                 for i in range(2)]
        assert first[0] != first[1] and all(len(item) == 17 and item.isdecimal() for item in first)
    print(f"{len(table)} seeded publish sequences match and independent boots use distinct IDs")


if __name__ == "__main__":
    main()
