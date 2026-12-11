"""Compare nested map writes, reads and query literals through REST and gRPC, and replay the recorded R10 cases."""
import argparse
import csv
import json
import pathlib
import re
import struct
import subprocess
import tempfile
from urllib.parse import unquote

from firestore_create_collection_id import DOCS, RESOURCE, STAMP, request, server
from firestore_grpc_kindless_list import fields, lf, one, vf


def integer(value):
    return {"integerValue": str(value)}


def mapping(items):
    return {"mapValue": {"fields": dict(items)}}


def test_value(key, level):
    implied_budget = 1500 - len("m." if level == "Direct" else "m.child.")
    labels = {
        "Ordinary": ["m", "a"], "EmptyMap": [], "EmptyKey": [""], "Limit": ["é" * 750],
        "PathLimit": ["k" * implied_budget], "PathAbove": ["k" * (implied_budget + 1)],
        "Overlong": ["é" * 750 + "x"], "Reserved": ["__bad__"], "Name": ["__name__"], "Type": ["__type__"],
        "TypeBeforeReserved": ["__type__", "__bad__"], "ReservedBeforeType": ["__bad__", "__type__"],
        "DeferredThenType": ["", "__type__"],
    }
    value = mapping((name, integer(1)) for name in labels[key])
    return mapping([("child", value)]) if level == "Nested" else value


def wire_value(value):
    if "integerValue" in value:
        return vf(2, int(value["integerValue"]))
    return lf(6, b"".join(lf(1, lf(1, key) + lf(2, wire_value(child)))
                          for key, child in value["mapValue"]["fields"].items()))


def read_map(data, entry_field):
    result = {}
    for n, entry in fields(data):
        if n != entry_field:
            continue
        key = one(entry, 1).decode()
        child = list(fields(one(entry, 2)))
        assert len(child) == 1, child
        tag, payload = child[0]
        assert tag in (2, 6), tag
        result[key] = integer(payload) if tag == 2 else mapping(read_map(payload, 1).items())
    return result


def parse_message(method, data):
    if method == "GetDocument":
        return one(data, 1).decode(), read_map(data, 2), [(n, v) for n, v in fields(data) if n not in (1, 2)]
    if method == "RunQuery":
        return [(n, parse_message("GetDocument", value) if n == 1 else value) for n, value in fields(data)]
    return list(fields(data))


def grpc(host, method, message, directory):
    headers = directory / "headers"
    body = directory / "body"
    cmd = ["curl", "-q", "--silent", "--show-error", "--max-time", "10", "--http2-prior-knowledge",
           "-H", "te: trailers", "-H", "authorization: Bearer owner", "-H", "content-type: application/grpc",
           "-D", str(headers), "-o", str(body), "--data-binary", "@-",
           f"http://{host}/google.firestore.v1.Firestore/{method}"]
    subprocess.run(cmd, input=struct.pack(">BI", 0, len(message)) + message, check=True)
    metadata = headers.read_text()
    codes = re.findall(r"^grpc-status:\s*(\d+)\s*$", metadata, re.I | re.M)
    assert len(codes) == 1, metadata
    messages = re.findall(r"^grpc-message:[ \t]*(.*)$", metadata, re.I | re.M)
    result = []
    raw = body.read_bytes()
    at = 0
    while at < len(raw):
        compression, size = struct.unpack_from(">BI", raw, at)
        assert compression == 0 and size <= len(raw) - at - 5
        at += 5
        result.append(parse_message(method, raw[at:at + size]))
        at += size
    return int(codes[0]), unquote(messages[0]) if messages else "", result


def query(collection, value):
    return {"structuredQuery": {"from": [{"collectionId": collection}], "where": {
        "fieldFilter": {"field": {"fieldPath": "m"}, "op": "EQUAL", "value": value}}}}


def write(name, value):
    return {"writes": [{"update": {"name": name, "fields": {"m": value}}}]}


def r10(host, expected):
    actual = {}
    for label, key in [("empty", ""), ("overlong", "k" * 1501), ("reserved", "__bad__"), ("type-tag", "__type__")]:
        value = mapping([(key, integer(1))])
        prefix = "writes/map-key-validation/" + label
        name = RESOURCE + "/mapValidation/" + label
        if label != "type-tag":
            actual[prefix + "/write"] = {
                "write": request(host, "POST", DOCS + ":commit", write(name, value)),
                "readback": request(host, "POST", DOCS + ":batchGet", {"documents": [name]})}
        actual[prefix + "/query"] = {"query": request(host, "POST", DOCS + ":runQuery", query("mapValidation", value))}
    differences = []
    for program, steps in actual.items():
        for step, (status, body) in steps.items():
            if status == 200:
                if isinstance(body, list):
                    for row in body:
                        if "readTime" in row:
                            assert row["readTime"] == STAMP
                            row["readTime"] = "<now>"
                got = {"status": status, "code": "OK", "body": body}
            else:
                err = (body[0] if isinstance(body, list) else body)["error"]
                got = {"status": status, "code": err["status"], "message": err["message"]}
            want = expected[program]["steps"][step]
            if want != got:
                differences.append((program, step, want, got))
    return differences


def collect(binary, profile, reference, rows, records, directory):
    observations = {}
    # Replay the production programs against a fresh database and clock, independently of the PICT cases.
    with server(binary, profile, reference) as host:
        recorded_differences = r10(host, records)
    with server(binary, profile, reference) as host:
        for label, entries in (("invalid child", [("__bad__", integer("bad"))]),
                               ("invalid sibling", [("__type__", integer(1)), ("zzz", integer("bad"))]),
                               ("invalid nested array", [("__bad__", {"arrayValue": "bad"})])):
            value = mapping(entries)
            name = RESOURCE + "/precedence/sample"
            observations[("REST", label, "write")] = request(host, "POST", DOCS + ":commit", write(name, value))
            observations[("REST", label, "query")] = request(host, "POST", DOCS + ":runQuery", query("precedence", value))
        writes = write(name, mapping([("a", {"arrayValue": "bad"})]))
        writes["writes"].extend(write(name + "2", mapping([("z", integer("bad"))]))["writes"])
        observations[("REST", "earlier malformed write")] = request(host, "POST", DOCS + ":commit", writes)
        for size in ("%2B1", "%2B%2B1"):
            observations[("REST", "page size", size)] = request(host, "GET", DOCS + "/precedence?pageSize=" + size)
        for i, row in enumerate(rows):
            collection = f"mapContent{i}"
            relative = "/" + collection + "/sample"
            name = RESOURCE + relative
            label = (row["Wire"], row["Key"], row["Level"], row["State"])
            value = test_value(row["Key"], row["Level"])
            if row["State"] == "Existing":
                status, _ = request(host, "PATCH", DOCS + relative, {"fields": {"keep": integer(41)}})
                assert status == 200, label
            if row["Wire"] == "REST":
                results = [request(host, "POST", DOCS + ":commit", write(name, value)),
                           request(host, "GET", DOCS + relative),
                           request(host, "POST", DOCS + ":runQuery", query(collection, value))]
            else:
                doc = lf(1, name) + lf(2, lf(1, "m") + lf(2, wire_value(value)))
                commit = lf(1, RESOURCE.removesuffix("/documents")) + lf(2, lf(1, doc))
                field_filter = lf(1, lf(2, "m")) + vf(2, 5) + lf(3, wire_value(value))
                structured = lf(2, lf(2, collection)) + lf(3, lf(2, field_filter))
                results = [grpc(host, "Commit", commit, directory), grpc(host, "GetDocument", lf(1, name), directory),
                           grpc(host, "RunQuery", lf(1, RESOURCE) + lf(2, structured), directory)]
            # Read back across transports too, checking that a refused write preserves the old document.
            state = request(host, "GET", DOCS + relative)
            if reference and results[0][0] not in (0, 200):
                if row["State"] == "Existing":
                    assert state[0] == 200 and state[1]["fields"] == {"keep": integer(41)}, label
                else:
                    assert state[0] == 404, label
            for key, result in zip(("write", "readback", "query", "REST state"), [*results, state]):
                observations[label + (key,)] = result
        return observations, recorded_differences


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    parser.add_argument("--r10", type=pathlib.Path, default=pathlib.Path.home() / "work/firebase-emulator/conformance"
                        / "fs-data-write-production-supplements/partial-7bfd51026a2ac56617d81504.json")
    args = parser.parse_args()
    records = json.loads(args.r10.read_text())["programs"]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-map-content.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        for profile in ("emulator", "strict"):
            expected, rust_r10 = collect(args.reference.resolve(), profile, True, rows, records, pathlib.Path(tmp))
            actual, native_r10 = collect(args.native.resolve(), profile, False, rows, records, pathlib.Path(tmp))
            differences = [(key, repr(expected[key])[:240], repr(actual[key])[:240])
                           for key in expected if expected[key] != actual[key]]
            assert not rust_r10, (profile, "Rust vs R10", rust_r10)
            assert not native_r10, (profile, "C vs R10", native_r10)
            assert not differences, (profile, "Rust vs C", differences)
            print(f"{profile}: {len(rows)} map cases and 7 recorded R10 programs match")


if __name__ == "__main__":
    main()
