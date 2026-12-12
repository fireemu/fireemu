"""Check Storage listener selection before dispatching uploads or cancellations on the shared port."""

import csv
import json
from pathlib import Path
import sys

from storage_declared_bucket import MAPPING, TARGETS, run
from storage_gcs_cancel_id import request


def exercise(host, operation):
    upload = "/upload/storage/v1/b/primary.bucket/o"
    media = upload + "?uploadType=media&name=media"
    valid = b"{}" + b" " * 70
    method, path, body = {
        "firebaseWrite": ("POST", "/v0/b/primary.bucket/o?name=firebase", valid),
        "mediaWrite": ("POST", media, valid),
        "malformedWrite": ("POST", media, b"x" * 72),
        "missingDelete": ("DELETE", upload, None),
        "unknownDelete": ("DELETE", upload + "?upload_id=unknown", None),
    }[operation]
    status, _, result = request(host, method, path, body)
    if status == 200:
        meta = json.loads(result)
        return status, meta["bucket"], meta["name"], meta["size"]
    if operation == "malformedWrite":
        error = json.loads(result)["error"]
        return status, error["code"], error["status"]
    return status, result


def observe(binary, reference, cases):
    results = {}
    for profile, selection, spill in sorted({(r["Profile"], r["Selection"], r["Spill"]) for r in cases}):
        group = [r for r in cases if (r["Profile"], r["Selection"], r["Spill"]) == (profile, selection, spill)]

        def probe(desc, dedicated):
            env = desc["environment"]
            assert "FIREBASE_AUTH_EMULATOR_HOST" not in env
            assert ("FIRESTORE_EMULATOR_HOST" in env) == (selection == "firestore")
            listener = dedicated if selection == "storage" else env["FIRESTORE_EMULATOR_HOST"]
            return [exercise(listener, r["Operation"]) for r in group]

        results[profile, selection, spill] = run(binary, reference, profile, "targets", TARGETS, MAPPING,
                                                  probe, only=selection, spill=spill == "on")
        if selection == "storage" and not reference:
            def shared(desc, dedicated):
                listener = desc["environment"]["FIRESTORE_EMULATOR_HOST"]
                assert listener != dedicated
                return [exercise(listener, r["Operation"]) for r in group]

            extra = run(binary, False, profile, "targets", TARGETS, MAPPING, shared,
                        only="storage,firestore", spill=spill == "on")
            assert extra == results[profile, selection, spill]
    return results


def main():
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-selected-listener.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    actual = observe(Path(sys.argv[1]).resolve(), False, cases)
    if len(sys.argv) > 2:
        expected = observe(Path(sys.argv[2]).resolve(), True, cases)
        differences = [(key, expected[key], value) for key, value in actual.items() if expected[key] != value]
        assert not differences, differences
    for (profile, selection, spill), results in actual.items():
        group = [r for r in cases if (r["Profile"], r["Selection"], r["Spill"]) == (profile, selection, spill)]
        for case, result in zip(group, results):
            operation = case["Operation"]
            if selection == "firestore":
                wanted = (400, 400, "INVALID_ARGUMENT") if operation == "malformedWrite" else (404, b"Not Found\n")
            elif operation == "missingDelete":
                wanted = 400, b"Bad Request"
            elif operation == "unknownDelete":
                wanted = 404, b"Not Found"
            else:
                wanted = 200, "primary.bucket", "firebase" if operation == "firebaseWrite" else "media", "72"
            assert result == wanted, (case, result)
    print(f"{len(cases)} Storage listener selections passed")


if __name__ == "__main__":
    main()
