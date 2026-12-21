"""Compare live Firestore single-field query targets over WebChannel and gRPC."""
import argparse
import base64
import csv
import json
import math
import random
import struct
import subprocess
from contextlib import contextmanager
from pathlib import Path

from firestore_grpc_kindless_list import fields, lf, one, take_varint, vf
from firestore_listen_query import ORDER, ROOT, query_target
from firestore_webchannel_document import DATABASE, DOCUMENT, Subscription, boundary, daemon, request, target_change

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/firestore-listen-filter.tsv"
SELECTOR = {"from": [{"collectionId": "items"}]}
FIELD = {"fieldPath": "n"}
EQUAL = {"field": FIELD, "op": "EQUAL", "value": {"integerValue": "17"}}
END = ("NO_CHANGE", [])
ADD = ("ADD", [2])
CURRENT = ("CURRENT", [2])


def commit(host, updates):
    writes = [{"delete": name} if content is None else {"update": {"name": name, "fields": content}}
              for name, content in updates.items()]
    status, _, body = request(host, "POST", "/v1/" + ROOT + ":commit", json.dumps({"writes": writes}))
    assert status == 200, (status, body)
    return json.loads(body)["commitTime"]


def query(criterion, ascending=False, *, unary=False):
    result = {**SELECTOR, "where": {"unaryFilter" if unary else "fieldFilter": criterion}}
    if ascending:
        result["orderBy"] = ORDER
    return query_target(ROOT, result)


def encode_value(value):
    if "integerValue" in value:
        return vf(2, int(value["integerValue"]))
    if "arrayValue" in value:
        return lf(9, b"".join(lf(1, encode_value(item)) for item in value["arrayValue"]["values"]))
    return lf(17, value["stringValue"])


def encode_target(criterion, ascending, *, unary=False):
    field = b""
    if "field" in criterion:
        field = lf(2 if unary else 1, lf(2, criterion["field"]["fieldPath"]))
    if "op" in criterion:
        field += vf(1 if unary else 2, criterion["op"])
    if "value" in criterion:
        field += lf(3, encode_value(criterion["value"]))
    structured = lf(2, lf(2, "items")) + lf(3, lf(3 if unary else 2, field))
    if ascending:
        structured += lf(4, lf(1, lf(2, "__name__")) + vf(2, 1))
    return lf(1, DATABASE) + lf(2, lf(2, lf(1, ROOT) + lf(2, structured)) + vf(5, 2))


def ids(data, number):
    values = [item for tag, item in fields(data) if tag == number]
    if values and isinstance(values[0], bytes):
        packed, = values
        value, consumed = take_varint(packed, 0)
        assert consumed == len(packed)
        return [value]
    return values


def document_fields(data, number):
    result = {}
    for tag, entry in fields(data):
        if tag != number:
            continue
        name = one(entry, 1).decode()
        result[name] = decode_value(one(entry, 2))
    return result


def decode_value(data):
    (kind, value), = fields(data)
    if kind == 2:
        return {"integerValue": str(value - (1 << 64) if value >= 1 << 63 else value)}
    if kind == 3:
        number, = struct.unpack("<d", value)
        return {"doubleValue": "NaN" if math.isnan(number) else number}
    if kind == 11:
        assert value == 0
        return {"nullValue": None}
    if kind == 6:
        return {"mapValue": {"fields": document_fields(value, 1)}}
    if kind == 9:
        return {"arrayValue": {"values": [decode_value(item) for tag, item in fields(value) if tag == 1]}}
    assert kind == 17, kind
    return {"stringValue": value.decode()}


class Grpc:
    def __init__(self, process):
        self.process = process

    def add(self, criterion, ascending=False, *, unary=False):
        self.process.stdin.write(base64.b64encode(encode_target(criterion, ascending, unary=unary)) + b"\n")
        self.process.stdin.flush()

    def remove(self):
        self.process.stdin.write(base64.b64encode(vf(3, 2)) + b"\n")
        self.process.stdin.flush()
        assert self.receive() == ("REMOVE", [2])

    def receive(self):
        line = self.process.stdout.readline()
        assert line, "Listen ended before the next snapshot"
        (tag, event), = fields(base64.b64decode(line.strip(), validate=True))
        if tag == 2:
            kind = ("NO_CHANGE", "ADD", "REMOVE", "CURRENT", "RESET")[one(event, 1) or 0]
            cause = one(event, 3)
            if cause:
                return kind, ids(event, 2), one(cause, 1), one(cause, 2).decode()
            if kind in ("CURRENT", "NO_CHANGE"):
                assert one(event, 6) and one(event, 4)
            return kind, ids(event, 2)
        if tag == 4:
            return "delete", one(event, 1).decode(), ids(event, 6)
        assert tag == 3, tag
        doc = one(event, 1)
        return "change", one(doc, 1).decode(), document_fields(doc, 2), ids(event, 5), ids(event, 6)

    def snapshot(self, timestamp):
        result = []
        while True:
            event = self.receive()
            result.append(event)
            if event == END or event[0] == "REMOVE":
                return result


class WebChannel:
    def __init__(self, host):
        self.host = host
        self.channel = None

    def add(self, criterion, ascending=False, *, unary=False):
        target = query(criterion, ascending, unary=unary)
        if self.channel is None:
            self.channel = Subscription(self.host, target)
        else:
            self.channel.forward(target)

    def remove(self):
        self.channel.forward({"removeTarget": 2})
        assert self.channel.until(bool) == [{"targetChange": {"targetChangeType": "REMOVE", "targetIds": [2]}}]

    def snapshot(self, timestamp):
        rows = self.channel.until(lambda batch: any(
            boundary(row) or "error" in row or target_change(row) == ("REMOVE", [2]) for row in batch))
        result = []
        for row in rows:
            if "documentChange" in row:
                change = row["documentChange"]
                doc = change["document"]
                assert doc["updateTime"] == timestamp, doc
                result.append(("change", doc["name"], doc["fields"], change["targetIds"], change.get("removedTargetIds", [])))
            elif "documentDelete" in row:
                item = row["documentDelete"]
                assert item["readTime"] == timestamp
                result.append(("delete", item["document"], item["removedTargetIds"]))
            else:
                event = target_change(row)
                assert event, row
                target = row["targetChange"]
                if event in (CURRENT, END):
                    assert base64.b64decode(target["resumeToken"], validate=True) and target["readTime"] == timestamp, target
                if "cause" in target:
                    event += (target["cause"]["code"], target["cause"]["message"])
                result.append(event)
        return result


@contextmanager
def listen(host, transport, method="Listen"):
    if transport == "webchannel":
        yield WebChannel(host)
        return
    with subprocess.Popen(["node", Path(__file__).with_suffix(".mjs"), host, method],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        try:
            yield Grpc(process)
        finally:
            process.stdin.close()
            try:
                if process.wait(timeout=8) != 0:
                    raise AssertionError("Listener exited unsuccessfully")
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


def record(path, item, revision):
    result = {"revision": {"integerValue": str(revision)}}
    if item is not None:
        if path == "data.n":
            result["data"] = {"mapValue": {"fields": {"n": item}}}
        else:
            result[path] = item
    return result


def change(content, removed=False):
    return ("change", DOCUMENT, content, [] if removed else [2], [2] if removed else [])


def exercise(binary, reference, row, text):
    path = "data.n" if row["Field"] == "nested" else "n"
    if row["Field"] == "string":
        match, other = {"stringValue": text}, {"stringValue": text + "x"}
    else:
        match, other = {"integerValue": "-17"}, {"integerValue": "17"}
    initial = {"match": match, "different": other, "missing": None}[row["Initial"]]
    start = record(path, initial, 0)
    criterion = {"field": {"fieldPath": path}, "op": "EQUAL" if row["Operator"] == "name" else 5, "value": match}
    with daemon(binary, row["Profile"], reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        at = commit(host, {DOCUMENT: start, ROOT + "/items/b": record(path, other, 0),
                           ROOT + "/items/c": record(path, None, 0), ROOT + "/other/x": record(path, match, 0)})
        with listen(host, row["Transport"]) as stream:
            stream.add(criterion, row["Order"] == "ascending")
            expected = [ADD] + ([change(start)] if initial == match else []) + [CURRENT, END]
            first = stream.snapshot(at)
            assert first == expected, (row, first, expected)
            transcript = [first]
            for revision, value in enumerate((match, match, other, match, None, match), 1):
                content = record(path, value, revision)
                at = commit(host, {DOCUMENT: content})
                events = stream.snapshot(at)
                assert events == [change(content, value != match), END], (row, events)
                transcript.append(events)
            at = commit(host, {DOCUMENT: None})
            events = stream.snapshot(at)
            assert events == [("delete", DOCUMENT, [2]), END], (row, events)
            transcript.append(events)
            if row["Transport"] == "webchannel":
                at = commit(host, {DOCUMENT: record(path, other, 8)})
                assert stream.snapshot(at) == [END]
            return transcript


def check_operators(binary, reference, profile):
    number = {"integerValue": "17"}
    array = {"arrayValue": {"values": [number]}}
    docs = {"a": {"n": number}, "b": {"n": {"integerValue": "18"}}, "c": {"n": {"integerValue": "16"}},
            "d": {"n": array}, "e": {"other": number}}
    cases = [
        ("LESS_THAN", "c"), ("LESS_THAN_OR_EQUAL", "ca"), ("GREATER_THAN", "b"),
        ("GREATER_THAN_OR_EQUAL", "ab"), ("EQUAL", "a"), ("NOT_EQUAL", "cbd"),
        ("ARRAY_CONTAINS", "d"), ("IN", "a"), ("ARRAY_CONTAINS_ANY", "d"), ("NOT_IN", "cbd"),
    ]
    prefix = ROOT + "/items/"
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        at = commit(host, {prefix + key: value for key, value in docs.items()})
        for transport in ("webchannel", "grpc"):
            with listen(host, transport) as stream:
                for index, (name, keys) in enumerate(cases, 1):
                    for op in ((name, index) if transport == "webchannel" else (index,)):
                        stream.add({"field": FIELD, "op": op, "value": array if index >= 8 else number})
                        changes = [("change", prefix + key, docs[key], [2], []) for key in keys]
                        events = stream.snapshot(at)
                        assert events == [ADD, *changes, CURRENT, END], (transport, op, events)
                        stream.remove()


def check_errors(binary, reference, profile):
    empty = "Invalid empty property path string."
    unknown = "Unknown FieldFilter operator."
    missing = "Cannot convert firestore.v1.Value with type unset."
    cases = [({}, empty), ({"field": {"fieldPath": ""}, "op": 5}, empty), ({"field": FIELD}, unknown),
             ({"field": FIELD, "op": 5}, missing)]
    cases.extend(({**EQUAL, "op": op}, unknown) for op in (-1, 0, 11, 2147483647))
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        at = commit(host, {DOCUMENT: {"n": EQUAL["value"]}})
        for transport in ("webchannel", "grpc"):
            with listen(host, transport) as stream:
                for criterion, message in cases:
                    stream.add(criterion)
                    events = stream.snapshot(at)
                    assert events == [("REMOVE", [2], 3, message)], (transport, criterion, events)
                stream.add({**EQUAL, "op": 5})
                assert stream.snapshot(at) == [ADD, change({"n": EQUAL["value"]}), CURRENT, END]
        empty_filter = query_target(ROOT, {**SELECTOR, "where": {}})
        rows = Subscription(host, empty_filter).until(bool)
        assert rows == [{"targetChange": {"targetChangeType": "REMOVE", "targetIds": [2],
                                         "cause": {"code": 3, "message": "Unknown Filter type."}}}], rows
        channel = Subscription(host, query(EQUAL))
        channel.until(lambda rows: any(boundary(row) for row in rows))
        channel.forward(query({}))
        rows = channel.until(bool)
        assert rows == [{"targetChange": {"targetChangeType": "REMOVE", "targetIds": [2],
                                         "cause": {"code": 6, "message": "Target ID already exists: 2"}}}], rows
        for invalid, message in [
                ({"field": {}}, "field.fieldPath is required"),
                ({"op": "BAD"}, "unknown field filter operator"),
                ({"op": 2147483648}, "unknown field filter operator"),
                ({"op": 5.5}, "unknown field filter operator"),
                ({"op": True}, "fieldFilter.op must be a string or enum number"),
                ({"value": {}}, "a value must have exactly one *Value key"),
                ({"value": {"integerValue": "!"}}, 'integerValue "!" is not an int64')]:
            rows = Subscription(host, query({**EQUAL, **invalid})).until(bool)
            assert rows == [{"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": message}}], (invalid, rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    with TABLE.open(newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    rng = random.Random(793)
    for row in rows:
        text = rng.randbytes(rng.choice([63, 64, 65, 127])).hex()
        if args.reference:
            expected = exercise(args.reference.resolve(), True, row, text)
        actual = exercise(args.native.resolve(), False, row, text)
        if args.reference:
            assert actual == expected, (row, actual, expected)
    for profile in ("emulator", "strict"):
        if args.reference:
            check_errors(args.reference.resolve(), True, profile)
            check_operators(args.reference.resolve(), True, profile)
        check_errors(args.native.resolve(), False, profile)
        check_operators(args.native.resolve(), False, profile)
    print(f"{len(rows)} filtered Listen histories, 10 field operators and request and target refusals passed")


if __name__ == "__main__":
    main()
