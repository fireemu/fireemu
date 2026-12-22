"""Compare Value decoding, refused queries and write clocks against Fireemu."""
import csv
import pathlib
import struct
import sys
import tempfile

from firestore_create_collection_id import DOCS, RESOURCE, request, server
from firestore_read_floor import decode_pb_fields, grpc_call, pb_field as field
from firestore_rest_value_errors import array, mapping, INTEGER

TABLE = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-oneof.tsv"
DB = RESOURCE.rsplit("/", 1)[0].encode()
PARENT = RESOURCE.encode()
FROM = field(2, field(2, b"items"))
QUERY = {"from": [{"collectionId": "items"}]}
EXTRA = {"stringValue": None}
VALUES = dict(single=INTEGER, before={**EXTRA, **INTEGER}, after={**INTEGER, **EXTRA},
              sentinel={"nullValue": None, **EXTRA}, two={**INTEGER, "stringValue": "x"},
              absent=EXTRA, unknown={"fooValue": 1}, map=mapping({**INTEGER, **EXTRA}),
              array=array({**EXTRA, **INTEGER}), empty={}, type={"stringValue": 1},
              unknownNull={**INTEGER, "fooValue": None})


def value_case(host, route, value, index):
    suffix = f"/items/d{index}"
    fields = {"n": value}
    if route == "patch":
        result = request(host, "PATCH", DOCS + suffix, {"fields": fields})
    elif route == "create":
        result = request(host, "POST", DOCS + "/items?documentId=d" + str(index), {"fields": fields})
    elif route in ("commit", "batchWrite", "transform"):
        write = {"update": {"name": RESOURCE + suffix, "fields": fields}}
        if route == "transform":
            write["update"]["fields"] = {}
            write["updateTransforms"] = [{"fieldPath": "n", "appendMissingElements": {"values": [value]}}]
            route = "commit"
        result = request(host, "POST", DOCS + ":" + route, {"writes": [write]})
        if result[0] == 200:
            result = request(host, "GET", DOCS + suffix)
    else:
        query = dict(QUERY)
        if route == "cursor":
            query.update(orderBy=[{"field": {"fieldPath": "n"}, "direction": "ASCENDING"}], startAt={"values": [value]})
            route = "runQuery"
        else:
            query["where"] = {"fieldFilter": {"field": {"fieldPath": "n"}, "op": "EQUAL", "value": value}}
        body = {"structuredQuery": query}
        if route == "runAggregationQuery":
            body["aggregations"] = [{"count": {}, "alias": "total"}]
            body = {"structuredAggregationQuery": body}
        result = request(host, "POST", DOCS + ":" + route, body)
        if result[0] == 200:
            return 200, None
    status, body = result
    if isinstance(body, list):
        body = body[0]
    return status, body.get("fields") if status == 200 else body["error"]["message"]


def vector_writes(host):
    """The size is judged before NaN, and a refused vector fails one write of a batch."""
    one, nan = {"doubleValue": 1}, {"doubleValue": "NaN"}
    for label, values in dict(finite=[one], infinite=[{"doubleValue": "-Infinity"}], nan=[nan], empty=[],
                              wide=[one] * 2049, wideNan=[nan] * 2049).items():
        fields = {"v": {"mapValue": {"fields": {"__type__": {"stringValue": "__vector__"}, "value": {"arrayValue": {"values": values}}}}}}
        path = "/vectors/" + label
        status, body = request(host, "PATCH", DOCS + path, {"fields": fields})
        yield ("vector", label), (status, body.get("fields") or body["error"]["message"])
        writes = [{"update": {"name": RESOURCE + path + suffix, "fields": data}} for suffix, data in (("A", fields), ("B", {}))]
        for method in ("commit", "batchWrite"):
            status, body = request(host, "POST", DOCS + ":" + method, {"writes": writes})
            yield ("vector", label, method), (status, body.get("status") or body.get("error", {}).get("message"))
        yield ("vector", label, "stored"), [request(host, "GET", DOCS + path + suffix)[0] for suffix in "AB"]


def refused():
    ref = field(2, b"v")
    yield "from", FROM
    yield "offset", field(6, 2**64 - 1)
    yield "direction", field(4, field(1, ref) + field(2, 7))
    yield "select", field(1, field(2, b""))
    yield "cursor", field(7, field(1, b""))
    yield "order", field(4, b"")
    yield "filter", field(3, b"")
    yield "composite", field(3, field(1, field(1, 7)))
    yield "unary", field(3, field(3, field(2, ref)))
    yield "field", field(3, field(2, field(1, ref) + field(3, field(2, 1))))
    yield "limit", field(5, field(1, 2**64 - 1))
    yield "arity", field(7, field(1, field(2, 1)) * 2)
    yield "missingField", field(9, b"")
    yield "missingVector", field(9, field(1, ref))
    yield "scalar", field(9, field(1, ref) + field(2, field(2, 1)))
    for label, elements in [("valid", [field(2, 1)]), ("empty", []), ("wide", [field(2, 1)] * 2049),
                            ("nan", [b"\x19" + struct.pack("<d", float("nan"))]),
                            ("text", [field(17, b"x")])]:
        values = b"".join(field(1, item) for item in elements)
        kind = field(1, b"__type__") + field(2, field(17, b"__vector__"))
        data = field(1, b"value") + field(2, field(9, values))
        vector = field(6, field(1, kind) + field(1, data))
        base = field(1, ref) + field(2, vector)
        nearest = base + field(3, 1) + field(4, field(1, 1))
        if label == "valid":
            yield "measure", field(9, base + field(3, 9))
            yield "missingLimit", field(9, base + field(3, 1))
            yield "threshold", field(9, nearest + field(6, b"\x09" + struct.pack("<d", float("inf"))))
            yield "reserved", field(9, nearest + field(5, b"__name__"))
        else:
            yield label, field(9, nearest)


def rows_for(name, profile):
    with TABLE.with_name(f"firestore-{name}.tsv").open() as stream:
        return [(a, b) for p, a, b in list(csv.reader(stream, delimiter="\t"))[1:] if p == profile]


def grpc_cases(host, root, profile):
    clauses = dict(refused())
    cases = rows_for("query-reasons", profile)
    assert set(cases) == {(method, label) for method in ("RunQuery", "RunAggregationQuery", "Listen") for label in clauses}
    for method, label in cases:
        sq = FROM + clauses[label]
        query = field(1, PARENT) + field(2, sq)
        agg = field(1, sq) + field(3, field(1, b"") + field(7, b"total"))
        listen = field(1, DB) + field(2, field(2, query) + field(5, 1))
        body = {"RunQuery": query, "RunAggregationQuery": field(1, PARENT) + field(2, agg), "Listen": listen}[method]
        status, message, raw = grpc_call(host, method, body, root)
        result = status, message
        if method == "Listen" and raw:
            change = dict(decode_pb_fields(raw[0]))[2]
            cause = dict(decode_pb_fields(dict(decode_pb_fields(change)).get(3, b"")))
            result = cause.get(1), cause.get(2)
        yield (method, label), result


def clocks(host, root, grpc):
    def call(method, message):
        status, reason, frames = grpc_call(host, method, message, root)
        assert status == "0", (method, status, reason)
        return decode_pb_fields(frames[0])

    def rest(method, suffix, body=None):
        status, data = request(host, method, DOCS + suffix, body)
        assert status == 200, (suffix, data)
        return data

    def snapshot():
        if grpc:
            row = dict(call("RunQuery", field(1, PARENT) + field(2, FROM)))
            return dict(decode_pb_fields(row[1]))[4], row[3]
        row = rest("POST", ":runQuery", {"structuredQuery": QUERY})[0]
        return row["document"]["updateTime"], row["readTime"]

    names = [RESOURCE + "/items/" + key for key in ("a", "b")]
    docs = [{"name": name, "fields": {"n": INTEGER}} for name in names]
    messages = [field(1, name.encode()) + field(2, field(1, b"n") + field(2, field(2, 1))) for name in names]
    missing = RESOURCE + "/items/missing"
    for i in (0, 1, 0):
        if grpc:
            stamp = dict(call("UpdateDocument", field(1, messages[i])))[4]
        else:
            stamp = rest("PATCH", names[i][len(RESOURCE):], docs[i])["updateTime"]
        yield stamp, snapshot()
    for method, tx, delete in [("Commit", False, False), ("BatchWrite", False, False),
                               ("DeleteDocument", False, True), ("Commit", True, False), ("Commit", True, True)]:
        if grpc:
            if method == "DeleteDocument":
                call(method, field(1, missing.encode()))
                yield snapshot()
                continue
            writes = [field(2, missing.encode())] if delete else [field(1, doc) for doc in messages]
            body = field(1, DB) + b"".join(field(2, write) for write in writes)
            if tx:
                body += field(3, dict(call("BeginTransaction", field(1, DB)))[1])
            yield call(method, body), snapshot()
        else:
            if method == "DeleteDocument":
                rest("DELETE", "/items/missing")
                yield snapshot()
                continue
            body = {"writes": [{"delete": missing}] if delete else [{"update": doc} for doc in docs]}
            if tx:
                body["transaction"] = rest("POST", ":beginTransaction", {})["transaction"]
            yield rest("POST", ":" + method[0].lower() + method[1:], body), snapshot()


def collect(binary, reference, profile, rows):
    with server(binary, profile, reference) as host, tempfile.TemporaryDirectory() as tmp:
        results = dict(grpc_cases(host, pathlib.Path(tmp), profile))
        vector = {"mapValue": {"fields": {"__type__": {"stringValue": "__vector__"},
                                         "value": array({"stringValue": "x", "doubleValue": None})}}}
        nearest = {"vectorField": {"fieldPath": "v"}, "queryVector": vector, "distanceMeasure": "EUCLIDEAN", "limit": 1}
        status, error = request(host, "POST", DOCS + ":runQuery", {"structuredQuery": dict(QUERY, findNearest=nearest)})
        results["findNearest", "element"] = status, error[0]["error"]["message"]
        results.update(vector_writes(host))
        for i, (_, route, shape) in enumerate(rows):
            results[route, shape] = value_case(host, route, VALUES[shape], i)
    steps = ["initial", "second", "identical", "commit", "batch", "delete", "txCommit", "txDelete"]
    for protocol in ("rest", "grpc"):
        selected = {step for proto, step in rows_for("write-clock", profile) if proto == protocol}
        assert selected == set(steps)
        with server(binary, profile, reference) as host, tempfile.TemporaryDirectory() as tmp:
            observations = list(clocks(host, pathlib.Path(tmp), protocol == "grpc"))
            assert len(observations) == len(steps)
            results.update({(protocol, step): observations[steps.index(step)] for step in selected})
    return results


def main():
    native, rust = map(pathlib.Path, sys.argv[1:])
    with TABLE.open() as stream:
        rows = list(csv.reader(stream, delimiter="\t"))[1:]
    differences = []
    pinned = 0
    for profile in ("strict", "emulator"):
        cases = [row for row in rows if row[0] == profile]
        expected = collect(rust.resolve(), True, profile, cases)
        actual = collect(native.resolve(), False, profile, cases)
        for key, want in expected.items():
            route, shape = key[:2]
            # ProtoJSON ignores null oneof members except NullValue. Rust 0.80.2 only
            # does this on strict queries. Check both the refusal and canonical fields.
            query = route in ("runQuery", "runAggregationQuery", "cursor")
            if profile == "emulator" or not query:
                if shape in ("before", "after", "sentinel", "map", "array"):
                    assert want == (400, "a value must have exactly one *Value key"), (key, want)
                    canonical = {"map": mapping(INTEGER), "array": array(INTEGER),
                                 "sentinel": {"nullValue": None}}.get(shape, INTEGER)
                    if route == "transform":
                        canonical = array(canonical)
                    want = (200, None if query else {"n": canonical})
                    if route == "transform" and shape == "array":
                        want = (400, "Nested arrays are not allowed")
                    pinned += 1
                elif shape == "absent":
                    assert want == (400, "stringValue must be a string"), (key, want)
                    want = (400, "a value must have exactly one *Value key")
                    pinned += 1
            if route == "findNearest" and profile == "emulator":
                assert want == (400, "a value must have exactly one *Value key"), want
                pinned += 1
                want = (400, "invalid value: vector element is not a number")
            if actual[key] != want:
                differences.append((profile, key, want, actual[key]))
    for row in differences:
        print(row)
    assert not differences, len(differences)
    print(f"{len(rows)} Value cases and two vector probes, 48 vector writes, {pinned} pinned ProtoJSON differences, 138 gRPC refusals and 32 clock steps")


if __name__ == "__main__":
    main()
