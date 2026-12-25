"""Compare both Auth admin query routes with the pinned Rust CLI."""

import argparse
import csv
import json
from pathlib import Path
import random
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import AuthClient, HEADERS, ROOT, ROUTE, running

PATHS = {"Query": ROUTE + ":query", "QueryAccounts": ROUTE.rsplit("/", 1)[0] + ":queryAccounts"}
USERS = [
    {"localId": "b", "email": "a@example.test", "displayName": "C"},
    {"localId": "c", "email": "b@example.test", "displayName": "A", "disabled": True},
    {"localId": "a", "email": "z@example.test", "displayName": "B"},
]
FIELDS = {
    "Expression": ("expression", {"Empty": [], "Null": None, "Object": {}, "Text": "expr",
                                  "Selector": [{"userId": "b"}], "Invalid": [None], "Oversize": [{}] * 129}),
    "Info": ("returnUserInfo", {"Yes": True, "No": False, "Null": None, "Text": "false", "Number": 0}),
    "Sort": ("sortBy", {"Email": "USER_EMAIL", "Name": "NAME", "Invalid": "BAD"}),
    "Order": ("order", {"Asc": "ASC", "Desc": "DESC", "Lower": "desc", "Number": 1}),
}
PAGES = {"Absent": {}, "Slice": {"limit": "1", "offset": 1}, "Zero": {"limit": 0},
         "Beyond": {"offset": 10}, "Negative": {"limit": -1}, "Invalid": {"limit": False, "offset": {}},
         "Null": {"limit": None, "offset": None}}


def payload(case):
    return PAGES[case["Page"]] | {
        name: options[case[axis]] for axis, (name, options) in FIELDS.items() if case[axis] != "Absent"
    }


def query(client, route, body):
    text = body if isinstance(body, str) else json.dumps(body)
    client.connection.request("POST", PATHS[route], text, HEADERS)
    response = client.connection.getresponse()
    return response.status, json.loads(response.read())


def corpus():
    rng = random.Random(793)
    for _ in range(48):
        yield {"order": rng.choice(["DESC", "DESC ", "ASC", 0, {}, None]),
               "sortBy": rng.choice(["USER_EMAIL", 5, None, "NAME"]),
               "returnUserInfo": rng.choice([True, False, "false", 0, None]),
               "expression": rng.choice([[], {}, None, False, [0], [{"userId": "b"}]]),
               "limit": rng.randrange(-1000, 10001), "offset": str(rng.randrange(-10, 11))}


def trial(client, mode, cases):
    results = {}
    for route in PATHS:
        results[route, "empty"] = query(client, route, {})
    status, body = client.request(":batchCreate", {"users": USERS})
    assert status == 200 and "error" not in body, body
    baseline = query(client, "Query", {})
    assert baseline[0] == 200 and baseline[1]["recordsCount"] == "3", baseline
    results["baseline"] = baseline
    for i, case in enumerate(cases):
        if case["Profile"] == mode:
            results[i] = query(client, case["Route"], payload(case))
    for route in PATHS:
        for n in (128, 129):
            results[route, "clauses", n] = query(client, route, {"expression": [{"userId": "b"}] * n})
        for n in (4096, 4097):
            results[route, "bytes", n] = query(client, route, {"expression": [{"userId": "x" * n}]})
        if mode == "Emulator":
            for raw in ("null", "[]", '"text"', "0", "{"):
                results[route, raw] = query(client, route, raw)
    if mode == "Emulator":
        for i, request in enumerate(corpus()):
            results["random", i] = query(client, tuple(PATHS)[i % 2], request)
    assert query(client, "QueryAccounts", {}) == baseline
    status, body = client.request(":batchDelete", {"localIds": ["b"], "force": True})
    assert status == 200 and "errors" not in body, body
    results["remaining"] = query(client, "QueryAccounts", {"order": "DESC"})
    if mode == "Emulator":
        # Cross multiple B-tree leaves with prefix-related IDs and insertion order distinct from UID order.
        ids = [f"m{i}" for i in range(70)]
        random.Random(793).shuffle(ids)
        status, body = client.request(":batchCreate", {"users": [{"localId": uid} for uid in ids]})
        assert status == 200 and "error" not in body, body
        for order in ("ASC", "DESC"):
            results[order] = query(client, "Query", {"limit": 1, "offset": 2, "order": order})
        # The old default limit truncated unpaged queries after 10,000 accounts.
        for first in range(72, 10001, 1000):
            users = [{"localId": f"large-{i}"} for i in range(first, min(first + 1000, 10001))]
            status, body = client.request(":batchCreate", {"users": users})
            assert status == 200 and "error" not in body, body
        results["unpaged"] = query(client, "QueryAccounts", {})
        results["count"] = query(client, "QueryAccounts", {"returnUserInfo": False, "limit": -1})
        assert results["count"] == (200, {"recordsCount": "10001"})
        assert results["unpaged"][0] == 200 and len(results["unpaged"][1]["userInfo"]) == 10001
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-admin-query.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    errors = []
    total = 0
    with tempfile.TemporaryDirectory(prefix="auth-admin-query-") as tmp:
        config = Path(tmp) / "fireemu.json"
        for mode in ("Emulator", "Strict", "Exact"):
            profile(config, mode)
            runs = []
            for binary, reference in ((args.reference, True), (args.native, False)):
                with running(binary.resolve(), reference, config, [], args.portctl) as address:
                    with AuthClient(address) as client:
                        runs.append(trial(client, mode, cases))
            expected, actual = runs
            total += len(expected)
            for key, value in expected.items():
                if actual[key] != value:
                    errors.append((mode, cases[key] if isinstance(key, int) else key,
                                   str(value)[:240], str(actual[key])[:240]))
    for error in errors:
        print(error)
    assert not errors, f"{len(errors)} Auth admin query differences"
    print(f"{total} Auth admin queries matched across three profiles, including {len(cases)} PICT rows")


if __name__ == "__main__":
    main()
