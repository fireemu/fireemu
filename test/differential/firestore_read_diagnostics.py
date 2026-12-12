"""Compare Firestore read refusals and their precedence on both public profiles."""
import argparse
import csv
from pathlib import Path

from firestore_create_collection_id import DOCS, STAMP, request, server


def perform(host, row):
    db = row["Database"]
    root = DOCS if db == "default" else DOCS.replace("(default)", db)
    stamp = {
        "omitted": None,
        "now": STAMP,
        "future": "2999-01-01T00:00:00Z",
        "after": "2026-02-01T08:00:00.000001Z",
        "submicro": "2026-02-01T08:00:00.000000001Z",
        "before": "2026-02-01T07:59:59.999999Z",
    }[row["Time"]]
    if row["Method"] == "get":
        return request(host, "GET", root + "/items/one" + ("?readTime=" + stamp if stamp else ""))
    if row["Method"] == "runQuery":
        payload = {"structuredQuery": {"from": [{"collectionId": "items"}]}}
    else:
        payload = {"documents": [root[len("/v1/"):] + "/items/one"]}
    if stamp:
        payload["readTime"] = stamp
    return request(host, "POST", root + ":" + row["Method"], payload)


def collect(binary, reference, cases):
    results = {}
    for profile in ("emulator", "strict"):
        with server(binary, profile, reference) as host:
            for i, row in enumerate(cases):
                if row["Profile"] == profile:
                    results[i] = perform(host, row)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-read-diagnostics.tsv"
    with table.open(newline="") as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    rust = collect(args.reference.resolve(), True, cases)
    native = collect(args.native.resolve(), False, cases)
    assert len(rust) == len(native) == len(cases) > 0
    delta = [i for i in range(len(cases)) if rust[i] != native[i]]
    for i in delta:
        print(i, *cases[i].values(), rust[i], native[i])
    assert not delta, delta
    print(f"{len(cases)} Firestore read responses match")


if __name__ == "__main__":
    main()
