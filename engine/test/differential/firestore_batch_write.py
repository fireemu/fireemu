"""Compare public BatchWrite responses and every document after a refused batch."""
import argparse
import csv
import json
from pathlib import Path
import random

from firestore_create_collection_id import DOCS, RESOURCE, STAMP, request, server


def integer(text):
    return {"integerValue": text}


def update(name, value="1"):
    return {"update": {"name": name, "fields": {"v": integer(value)}}}


def batch(names, variant, at, existing=False):
    writes = [update(name) for name in names]
    if variant == "missing-operation":
        writes[at] = {}
    elif variant == "no-operation":
        writes[at] = {"currentDocument": {"exists": False}}
    elif variant == "precondition":
        writes[at]["currentDocument"] = {"exists": not existing}
    elif variant != "valid":
        writes[at]["update"]["fields"] = {
            "empty-field-name": {"": integer("1")},
            "reserved-field-name": {"__bad__": integer("1")},
            "undecodable-value": {"bad": {"arrayValue": {"values": "not-an-array"}}},
            "bad-timestamp": {"v": {"timestampValue": "yesterday"}},
            "unknown-value-kind": {"v": {"fooValue": 1}},
            "two-fields-bad-integer": {"z": integer("1"), "a": integer("not-a-number")},
            "bad-integer": {"v": integer("not-a-number")},
            "competing-values": {"z": integer("bad-z"), "a": integer("bad-a")},
        }[variant]
    return {"writes": writes}


def recorded(host, records):
    differences = []
    for key, program in records.items():
        variant = key.split("/")[-1]
        legacy = variant in ("missing-operation", "undecodable-value")
        if legacy:
            tag = "a" if variant == "missing-operation" else "b"
            names = [f"{RESOURCE}/oracle/{'a' * 32}/limits-03/bw-{tag}-{i}" for i in range(3)]
            body = batch(names, variant, 1)
            for i, write in enumerate(body["writes"]):
                if write:
                    write["currentDocument"] = {"exists": False}
                    if i != 1:
                        write["update"]["fields"]["v"] = integer(str(i // 2 if tag == "a" else i + 2))
            steps = {"observation-0": request(host, "POST", DOCS + ":batchWrite", body)}
            for i, name in enumerate(names if tag == "b" else names[::2]):
                steps[f"observation-{i + 1}"] = request(host, "GET", "/v1/" + name)
        else:
            names = [f"{RESOURCE}/batchInvalid/{variant}-{suffix}" for suffix in ("first", "middle", "last")]
            steps = {"batch-write": request(host, "POST", DOCS + ":batchWrite", batch(names, variant, 1)),
                     "readback": request(host, "POST", DOCS + ":batchGet", {"documents": names})}
        assert steps.keys() == program["steps"].keys()
        for label, (status, response) in steps.items():
            want = program["steps"][label]
            if status == 200:
                # BatchGet may return the missing documents in any order.
                assert all(row["readTime"] == STAMP for row in response)
                got = {"status": status, "code": "OK", "body": sorted(
                    [dict(row, readTime="<now>") for row in response], key=lambda row: row["missing"])}
                want = dict(want, body=sorted(want["body"], key=lambda row: row["missing"]))
            else:
                got = {"status": status, "code": response["error"]["status"], "message": response["error"]["message"]}
            if got != want:
                differences.append((variant, label, want, got))
    return differences


def exercise(binary, profile, reference, rows, records):
    with server(binary, profile, reference) as host:
        differences = recorded(host, records)
    observations = {}
    with server(binary, profile, reference) as host:
        for i, row in enumerate(rows):
            names = [f"{RESOURCE}/batch{i}/{suffix}" for suffix in ("first", "middle", "last")]
            existing = row["State"] == "existing"
            variant = row["Variant"]
            at = ("first", "middle", "last").index(row["Position"])
            if existing:
                for name in names:
                    assert request(host, "PATCH", "/v1/" + name, {"fields": {"old": integer("42")}})[0] == 200
            body = batch(names, variant, at, existing)
            result = request(host, "POST", DOCS + ":batchWrite", body)
            observations[i, "response"] = result
            assert result[0] == (200 if variant in ("valid", "precondition") else 400), (row, result)
            for j, name in enumerate(names):
                state = request(host, "GET", "/v1/" + name)
                observations[i, j] = state
                applied = variant == "valid" or (variant == "precondition" and j != at)
                assert state[0] == (200 if applied or existing else 404), (row, name, state)
                if state[0] == 200:
                    assert state[1]["fields"] == ({"v": integer("1")} if applied else {"old": integer("42")})
        duplicate = update(RESOURCE + "/batchDuplicate/first")
        other = update(RESOURCE + "/batchDuplicate/last")
        observations["duplicate"] = request(host, "POST", DOCS + ":batchWrite", {"writes": [duplicate, other, duplicate]})
        for suffix in ("first", "last"):
            observations["duplicate", suffix] = request(host, "GET", DOCS + "/batchDuplicate/" + suffix)
            assert observations["duplicate", suffix][0] == 404
        rng = random.Random(58)
        for i in range(24):
            fields = [f"k{n}" for n in range(rng.randrange(2, 24))]
            rng.shuffle(fields)
            bad = rng.choice(fields)
            write = update(RESOURCE + "/order/test")
            write["update"]["fields"] = {k: integer('bad"\n' if k == bad else "1") for k in fields}
            observations["order", i] = request(host, "POST", DOCS + ":batchWrite", {"writes": [write]})
        for label, writes in [
            ("typed error before operation", [{}, {"update": {"name": names[0], "fields": {"v": integer("bad")}}}]),
            ("typed error before key", [{"update": {"name": names[0], "fields": {"": integer("bad")}}}]),
            ("quoted unknown key", [{"update": {"name": names[0], "fields": {"v": {'q"\n': 1}}}}]),
        ]:
            observations[label] = request(host, "POST", DOCS + ":batchWrite", {"writes": writes})
    return differences, observations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--conformance", type=Path, default=Path.home() / "work/firebase-emulator/conformance")
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-batch-write.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    variants = {row["Variant"] for row in rows} - {"competing-values", "valid", "precondition"}
    keys = {"writes/batch-write-malformed/" + variant for variant in variants}
    records = {}
    for path in [args.conformance / "fs-data-write-production-matrix.json",
                 args.conformance / "fs-data-write-production-supplements/partial-7bfd51026a2ac56617d81504.json"]:
        records.update({k: v for k, v in json.loads(path.read_bytes())["programs"].items() if k in keys})
    assert keys == records.keys() and len(keys) == 9
    failures = []
    for profile in ("strict", "emulator"):
        rust, expected = exercise(args.reference.resolve(), profile, True, rows, records)
        native, actual = exercise(args.native.resolve(), profile, False, rows, records)
        diff = [(key, expected[key], actual[key]) for key in expected if expected[key] != actual[key]]
        print(f"{profile}: {len(records)} recorded programs, {len(rows)} PICT rows, {len(expected)} public observations")
        for comparison, errors in [("Rust vs R10", rust), ("native vs R10", native), ("Rust vs native", diff)]:
            print(f"{comparison}: {len(errors)} differences")
            if errors:
                failures.append((profile, comparison, errors[:10]))
    assert not failures, failures


if __name__ == "__main__":
    main()
