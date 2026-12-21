"""Compare display metadata of imported synthetic providers through administrative account reads."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import HEADERS, ROOT, ROUTE, request, running


def providers(case, uid):
    first = {"providerId": "oidc.zulu", "rawId": uid + "-z"}
    second = {"providerId": "oidc.alpha", "rawId": uid + "-a", "displayName": "Other", "photoUrl": "https://example.test/other"}
    for field, key, text in (("displayName", "Name", "Display"), ("photoUrl", "Photo", "https://example.test/photo")):
        if case[key] != "Missing":
            first[field] = "" if case[key] == "Empty" else text
    return [first, second] if case["Order"] == "Forward" else [second, first]


def download(address):
    conn = http.client.HTTPConnection(address, timeout=5)
    try:
        conn.request("GET", ROUTE + ":batchGet?maxResults=100", headers=HEADERS)
        response = conn.getresponse()
        assert response.status == 200
        return json.loads(response.read())["users"]
    finally:
        conn.close()


def exercise(root, mode, cases, engine, portctl):
    root.mkdir()
    config = root / "config.json"
    profile(config, mode)
    users = [{"localId": f"user-{i}", "displayName": "Account", "photoUrl": "https://example.test/account",
              "providerUserInfo": providers(case, f"user-{i}")} for i, case in enumerate(cases)]
    with running(*engine, config, [], portctl) as address:
        status, batch = request(address, ":batchCreate", {"users": users})
        assert status == 200 and not batch.get("error"), (mode, batch)
        status, lookup = request(address, ":lookup", {"localId": [u["localId"] for u in users]})
        assert status == 200
        projected = []
        for rows in (lookup["users"], download(address)):
            actual = {row["localId"]: row["providerUserInfo"] for row in rows}
            for case, u in zip(cases, users):
                expected = [p | {"federatedId": p["rawId"]} for p in u["providerUserInfo"]]
                assert actual[u["localId"]] == expected, (case, actual[u["localId"]], expected)
            projected.append(actual)
    return projected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-provider-display.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("Strict", "Emulator", "Exact"):
            selected = [case for case in cases if case["Profile"] == mode]
            a, b = [exercise(Path(tmp) / f"{mode}-{ref}", mode, selected, (binary.resolve(), ref), args.portctl)
                    for binary, ref in ((args.reference, True), (args.native, False))]
            assert a == b
    print(f"{len(cases)} provider display import, lookup and download cases matched")


if __name__ == "__main__":
    main()
