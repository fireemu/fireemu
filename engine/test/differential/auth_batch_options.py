"""Check request-wide Auth import options and the public timestamps of accepted rows."""

import argparse
import csv
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, ROOT, running


OPTIONS = {
    "Omitted": {}, "Null": {"hashAlgorithm": None}, "Number": {"hashAlgorithm": 7},
    "Bool": {"hashAlgorithm": False}, "Unknown": {"hashAlgorithm": "NOT_A_HASH"},
    "Valid": {"hashAlgorithm": "BCRYPT"}, "InvalidOptions": {"hashAlgorithm": "SHA256", "rounds": -1},
}
TIMES = {"Absent": {}, "Both": {"createdAt": "1600000000000", "lastLoginAt": "1600000000042"},
         "Zero": {"createdAt": "0", "lastLoginAt": 0}}
ROWS = {"Ordinary": {}, "Raw": {"rawPassword": "fixture", "passwordHash": "not base64!"},
        "ProfileError": {"displayName": 7}}


def observe(binary, rust, config, cases):
    result = []
    with running(binary.resolve(), rust, config, ["--storage-port", "0"], None) as address, AuthClient(address) as client:
        for i, case in enumerate(cases):
            ids = [f"options-{i}-{part}" for part in ("before", "subject", "after")]
            rows = [{"localId": uid} for uid in ids]
            rows[1].update(email=ids[1] + "@example.test", **TIMES[case["Times"]], **ROWS[case["Row"]])
            status, response = client.request(":batchCreate", {"users": rows, **OPTIONS[case["Algorithm"]]})
            lookup, body = client.request(":lookup", {"localId": ids})
            assert lookup == 200 and status in (200, 400)
            visible = {u["localId"]: (u.get("createdAt"), u.get("lastLoginAt"), "passwordHash" in u,
                                      "passwordUpdatedAt" in u) for u in body.get("users", [])}
            expected = set(ids) if status == 200 else set()
            if response.get("error"):
                expected.discard(ids[1])
            assert set(visible) == expected, (case, visible)
            result.append((status, response, visible))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-batch-options.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        for mode in ("Emulator", "Strict", "Exact"):
            cases = [row for row in rows if row["Profile"] == mode]
            profile(config, mode)
            rust = observe(args.reference, True, config, cases)
            native = observe(args.native, False, config, cases)
            assert len(cases) == len(rust) == len(native)
            differences.extend((case, r, c) for case, r, c in zip(cases, rust, native) if r != c)
    assert not differences, (len(differences), differences[:3])
    print(f"{len(rows)} Auth request options and stored timestamp cases match")


if __name__ == "__main__":
    main()
