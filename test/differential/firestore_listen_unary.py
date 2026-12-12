"""Compare unary Firestore query subscriptions on public WebChannel and gRPC streams."""
import argparse
import csv
import json
import random
from pathlib import Path

from firestore_listen_filter import (
    ADD, CURRENT, DOCUMENT, END, FIELD, ROOT, SELECTOR, Subscription, change, commit, daemon, listen, query, record, request,
)

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/firestore-listen-unary.tsv"
OPERATORS = {"IS_NAN": 2, "IS_NULL": 3, "IS_NOT_NAN": 4, "IS_NOT_NULL": 5}
MATCHES = {
    "IS_NAN": {"nan"},
    "IS_NULL": {"null"},
    "IS_NOT_NAN": {"ordinary", "text"},
    "IS_NOT_NULL": {"nan", "ordinary", "text"},
}


def exercise(binary, reference, row, ordinary):
    values = {"missing": None, "null": {"nullValue": None}, "nan": {"doubleValue": "NaN"},
              "ordinary": {"integerValue": str(ordinary)}, "text": {"stringValue": "NaN"}}
    operator = row["Operator"]
    matches = MATCHES[operator]
    path = "data.n" if row["Field"] == "nested" else "n"
    criterion = {"field": {"fieldPath": path}, "op": operator if row["Encoding"] == "name" else OPERATORS[operator]}
    start = record(path, values[row["Initial"]], 0)
    # Interleave a matching value so every write produces an observable event on both transports.
    hit = sorted(matches)[0]
    steps = [hit, hit]
    for kind in values:
        steps.extend([kind, hit])
    with daemon(binary, row["Profile"], reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        at = commit(host, {DOCUMENT: start, ROOT + "/items/b": record(path, None, 0),
                           ROOT + "/other/x": record(path, values[hit], 0)})
        with listen(host, row["Transport"]) as stream:
            stream.add(criterion, row["Order"] == "ascending", unary=True)
            first = stream.snapshot(at)
            if row["Order"] == "ascending" and operator in ("IS_NOT_NULL", "IS_NOT_NAN"):
                assert first == [("REMOVE", [2], 3, "order by clause cannot contain more fields after the key")], (row, first)
                return [first]
            expected = [ADD] + ([change(start)] if row["Initial"] in matches else []) + [CURRENT, END]
            assert first == expected, (row, first, expected)
            transcript = [first]
            for revision, kind in enumerate(steps, 1):
                content = record(path, values[kind], revision)
                at = commit(host, {DOCUMENT: content})
                events = stream.snapshot(at)
                assert events == [change(content, kind not in matches), END], (row, kind, events)
                transcript.append(events)
            at = commit(host, {DOCUMENT: None})
            events = stream.snapshot(at)
            assert events == [("delete", DOCUMENT, [2]), END], (row, events)
            return transcript + [events]


def check_errors(binary, reference, profile):
    absent = "Unsupported UnaryFilter operand type (non-FIELD)."
    empty = "Invalid empty property path string."
    unknown = "Unknown UnaryFilter operator."
    cases = [({}, absent), ({"op": 3}, absent), ({"field": {"fieldPath": ""}}, empty),
             ({"field": {"fieldPath": ""}, "op": 3}, empty), ({"field": FIELD}, unknown)]
    cases.append(({"field": {"fieldPath": "n" * 1501}, "op": 1}, "property path is longer than 1500 bytes."))
    grammar = ('Invalid property path "a..b". Unquoted property paths must match regex ([a-zA-Z_][a-zA-Z_0-9]*), '
               r'and quoted property paths must match regex (`(?:[^`\\]|(?:\\.))+`)')
    cases.append(({"field": {"fieldPath": "a..b"}, "op": 1}, grammar))
    cases.extend(({"field": FIELD, "op": op}, unknown) for op in (-2147483648, -1, 0, 1, 6, 2147483647))
    valid = {"field": FIELD, "op": 3}
    wrong_type = "unaryFilter.op must be a string or enum number"
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        # REST shares this parser. Out-of-range integers fail before the semantic operator check.
        where = {"unaryFilter": {"field": FIELD, "op": 2147483648}}
        payload = json.dumps({"structuredQuery": {**SELECTOR, "where": where}})
        status, _, reply = request(host, "POST", "/v1/" + ROOT + ":runQuery", payload)
        assert status == 400 and json.loads(reply) == [
            {"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": wrong_type}}
        ], (profile, status, reply)
        doc = {"n": {"nullValue": None}}
        at = commit(host, {DOCUMENT: doc})
        for transport in ("webchannel", "grpc"):
            with listen(host, transport) as stream:
                for criterion, message in cases:
                    stream.add(criterion, unary=True)
                    events = stream.snapshot(at)
                    assert events == [("REMOVE", [2], 3, message)], (transport, criterion, events)
                stream.add(valid, unary=True)
                assert stream.snapshot(at) == [ADD, change(doc), CURRENT, END]
                stream.add({}, unary=True)
                assert stream.snapshot(at) == [("REMOVE", [2], 6, "Target ID already exists: 2")]
        for invalid, message in [
                ({"field": {}}, "field.fieldPath is required"),
                ({"field": None}, "field.fieldPath is required"),
                ({"op": "BAD", "field": {}}, "unknown unary filter operator"),
                ({"op": 2147483648}, wrong_type), ({"op": 2.5}, wrong_type),
                ({"op": True}, wrong_type), ({"op": None}, wrong_type)]:
            rows = Subscription(host, query({**valid, **invalid}, unary=True)).until(bool)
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
        ordinary = rng.randint(-(1 << 63), (1 << 63) - 1)
        if args.reference:
            expected = exercise(args.reference.resolve(), True, row, ordinary)
        actual = exercise(args.native.resolve(), False, row, ordinary)
        if args.reference:
            assert actual == expected, (row, actual, expected)
    for profile in ("emulator", "strict"):
        if args.reference:
            check_errors(args.reference.resolve(), True, profile)
        check_errors(args.native.resolve(), False, profile)
    print(f"{len(rows)} unary Listen histories, four operators and request and target refusals passed")


if __name__ == "__main__":
    main()
