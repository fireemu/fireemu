"""Check row error priority and partial success on both sides of a rejected Auth import."""

import argparse
import csv
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, ROOT, running

INPUT = {
    "Absent": {},
    "Null": {"rawPassword": None, "salt": None, "passwordHash": None},
    "RawType": {"rawPassword": 7},
    "RawControl": {"rawPassword": "\x01"},
    "HashType": {"passwordHash": 7},
    "EmptyHash": {"passwordHash": "", "salt": 7},
    "MarkerHash": {"passwordHash": "fakeHash:other"},
    "MarkerSalt": {"passwordHash": "YQ==", "salt": "fakeHash:other"},
    "SaltType": {"passwordHash": "YQ==", "salt": 7},
    "RawSaltType": {"rawPassword": "fixture", "salt": 7},
    "IgnoredHash": {"rawPassword": "fixture", "passwordHash": 7},
    "Literal": {"passwordHash": "not-base64!"},
    "LiteralSalt": {"passwordHash": "YQ==", "salt": "not-base64!"},
    "LiteralWrongSalt": {"passwordHash": "not-base64!", "salt": 7},
    "IgnoredSalt": {"salt": 7},
}
LATER = {"None": {}, "Display": {"displayName": 7}, "Photo": {"photoUrl": 7}, "Disabled": {"disabled": 7}}


def observe(binary, rust, config, cases):
    result = []
    with running(binary.resolve(), rust, config, ["--storage-port", "0"], None) as address, AuthClient(address) as client:
        for index, case in enumerate(cases):
            ids = [f"priority-{index}-{part}" for part in ("before", "subject", "after")]
            rows = [{"localId": uid} for uid in ids]
            target = rows[1]
            target.update(INPUT[case["Input"]])
            target.update(LATER[case["Later"]])
            if case["Earlier"] == "Factor":
                target["mfaInfo"] = [7]
            status, body = client.request(":batchCreate", {"users": rows})
            assert status == 200, (case, status)
            status, lookup = client.request(":lookup", {"localId": ids})
            visible = sorted(user["localId"] for user in lookup["users"])
            assert status == 200 and ids[0] in visible and ids[2] in visible, (case, visible)
            assert (ids[1] in visible) == (not body.get("error")), case
            result.append((body, visible))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-batch-priority.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    mismatches = []
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        for mode in ("Emulator", "Strict", "Exact"):
            cases = [row for row in rows if row["Profile"] == mode]
            profile(config, mode)
            rust = observe(args.reference, True, config, cases)
            native = observe(args.native, False, config, cases)
            assert len(rust) == len(native) == len(cases)
            mismatches.extend((case, left, right) for case, left, right in zip(cases, rust, native) if left != right)
    for mismatch in mismatches:
        print(mismatch)
    assert not mismatches, f"{len(mismatches)} Auth batch priority mismatches"
    print(f"{len(rows)} Auth import error priorities and row sets match")


if __name__ == "__main__":
    main()
