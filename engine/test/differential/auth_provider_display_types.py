"""Check provider display type errors and sibling row persistence against Rust."""

import argparse
import csv
from pathlib import Path
import tempfile

from auth_provider_display import download
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, request, running


def exercise(engine, reference, root, mode, cases, portctl):
    root.mkdir()
    config = root / "config.json"
    profile(config, mode)
    users, expected, errors = [], {}, []
    values = {"Null": None, "Empty": "", "Text": "Label", "Number": 42, "Bool": False, "Array": [], "Object": {}}
    for index, case in enumerate(cases):
        uid = f"row-{index}"
        providers = [{"providerId": f"oidc.{side}", "rawId": f"{uid}-{side}"} for side in ("left", "right")]
        provider = providers[0 if case["Position"] == "First" else 1]
        keys = {"Name": ["displayName"], "Photo": ["photoUrl"], "Both": ["displayName", "photoUrl"]}[case["Field"]]
        if case["Value"] != "Missing":
            provider.update(dict.fromkeys(keys, values[case["Value"]]))
        users.append({"localId": uid, "providerUserInfo": providers})
        if case["Value"] in ("Number", "Bool", "Array", "Object"):
            errors.append({"index": index, "message": f"INVALID_ARGUMENT : {keys[0]} must be a string"})
        else:
            expected[uid] = [{k: v for k, v in p.items() if v is not None} | {"federatedId": p["rawId"]} for p in providers]
    with running(engine, reference, config, [], portctl) as address:
        status, response = request(address, ":batchCreate", {"users": users})
        assert status == 200 and response.get("error", []) == errors, (mode, response, errors)
        status, lookup = request(address, ":lookup", {"localId": [row["localId"] for row in users]})
        assert status == 200
        for result in (lookup["users"], download(address)):
            assert {u["localId"]: u["providerUserInfo"] for u in result} == expected
        existing = next(iter(expected))
        before = expected[existing]
        invalid_update = {"localId": existing, "providerUserInfo": [
            {"providerId": "oidc.new", "rawId": "fresh", "photoUrl": False}]}
        status, response = request(address, ":batchCreate", {"allowOverwrite": True, "users": [invalid_update]})
        assert status == 200 and response.get("error") == [
            {"index": 0, "message": "INVALID_ARGUMENT : photoUrl must be a string"}]
        status, lookup = request(address, ":lookup", {"localId": [existing]})
        assert status == 200 and lookup["users"][0]["providerUserInfo"] == before
        for reserved in ("phone", "password"):
            uid = "synthetic-" + reserved
            status, response = request(address, ":batchCreate", {"users": [
                {"localId": uid, "providerUserInfo": [{"providerId": reserved, "displayName": 42, "photoUrl": []}]}]})
            assert status == 200 and not response.get("error")
            status, lookup = request(address, ":lookup", {"localId": [uid]})
            assert status == 200 and lookup["users"][0]["localId"] == uid
            assert not lookup["users"][0].get("providerUserInfo")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-provider-display-types.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("Strict", "Emulator", "Exact"):
            for ref, binary in ((True, args.reference), (False, args.native)):
                exercise(binary.resolve(), ref, Path(tmp) / f"{mode}-{ref}", mode,
                         [c for c in cases if c["Profile"] == mode], args.portctl)
    print(f"{len(cases)} provider display type cases matched")


if __name__ == "__main__":
    main()
