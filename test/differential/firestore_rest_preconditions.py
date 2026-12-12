"""Compare REST write preconditions and read back every touched document."""
import csv
from pathlib import Path
import sys
from urllib.parse import quote, urlencode

from firestore_create_collection_id import DOCS, RESOURCE, request, server

BEFORE = {"fields": {"a": {"integerValue": "1"}}}
AFTER = {"fields": {"a": {"integerValue": "2"}}}
OLD_TIME = "2000-01-01T00:00:00Z"


def write(kind, path, precondition=None):
    name = RESOURCE + path
    op = {"update": {"name": name, **AFTER}} if kind == "update" else {kind: name}
    if precondition is not None:
        op["currentDocument"] = precondition
    return op


def run_case(host, index, row):
    route, condition = row["Route"], row["Condition"]
    suffix = f"/items{index}/target" if row["Path"] == "root" else f"/roots/r/items{index}/café"
    path = DOCS + quote(suffix)
    seeded = condition in ("present-absent", "stale-time", "matching-time")
    before_version = None
    if seeded:
        status, seeded_doc = request(host, "PATCH", path, BEFORE)
        assert status == 200, (row, seeded_doc)
        before_version = seeded_doc["updateTime"]
    precondition = {
        "missing-exists": {"exists": True},
        "present-absent": {"exists": False},
        "stale-time": {"updateTime": OLD_TIME},
        "missing-time": {"updateTime": OLD_TIME},
        "matching-time": {"updateTime": before_version},
        "unconditional": None,
    }[condition]

    earlier = []
    if route == "atomic":
        first, second = f"/atomic{index}/new", f"/atomic{index}/existing"
        status, seed = request(host, "PATCH", DOCS + second, BEFORE)
        assert status == 200, (row, seed)
        earlier = [(first, None), (second, seed["updateTime"])]
        result = request(host, "POST", DOCS + ":commit", {
            "writes": [write("update", first), write("update", second), write("update", suffix, precondition)],
        })
    elif route == "create":
        collection, name = path.rsplit("/", 1)
        result = request(host, "POST", collection + "?documentId=" + name, AFTER)
    elif route in ("patch", "delete"):
        params = {
            "currentDocument." + key: str(value).lower() if isinstance(value, bool) else value
            for key, value in (precondition or {}).items()
        }
        if route == "patch":
            params["updateMask.fieldPaths"] = "a"
        query = "?" + urlencode(params) if params else ""
        result = request(host, route.upper(), path + query, AFTER if route == "patch" else None)
    else:
        kind = "delete" if route == "commit-delete" else route
        result = request(host, "POST", DOCS + ":commit", {"writes": [write(kind, suffix, precondition)]})

    expected = {
        "missing-exists": 404, "present-absent": 409, "stale-time": 400, "missing-time": 400,
        "matching-time": 200, "unconditional": 200,
    }[condition]
    assert result[0] == expected, (row, result)
    status, stored = request(host, "GET", path)
    if expected == 200 and route in ("delete", "commit-delete"):
        assert status == 404, (row, stored)
    elif expected == 200 and route in ("patch", "update"):
        assert status == 200 and stored["fields"] == AFTER["fields"], (row, stored)
    elif seeded:
        assert status == 200 and stored["fields"] == BEFORE["fields"], (row, stored)
        assert stored["updateTime"] == before_version, (row, stored)
    else:
        assert status == 404, (row, stored)
    for name, version in earlier:
        prior_status, prior = request(host, "GET", DOCS + name)
        if version is None:
            assert prior_status == 404, (row, name, prior)
        else:
            assert prior_status == 200 and prior["fields"] == BEFORE["fields"], (row, name, prior)
            assert prior["updateTime"] == version, (row, name, prior)
    return result if expected != 200 else (200, None)


def collect(binary, reference, profile, cases):
    with server(binary, profile, reference) as host:
        return [run_case(host, i, row) for i, row in enumerate(cases)]


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-preconditions.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("emulator", "strict"):
        rows = [row for row in cases if row["Profile"] == profile]
        expected = collect(rust, True, profile, rows)
        actual = collect(native, False, profile, rows)
        differences.extend((row, want, got) for row, want, got in zip(rows, expected, actual) if want != got)
    assert not differences, differences
    print(f"{len(cases)} Firestore REST write precondition cases match")


if __name__ == "__main__":
    main()
