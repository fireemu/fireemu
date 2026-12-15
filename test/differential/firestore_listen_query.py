"""Compare public Firestore CI=1 collection subscriptions with the Rust daemon."""
import argparse
import base64
import csv
import random
from pathlib import Path

from firestore_webchannel_document import (
    DATABASE, STAMP, Subscription, add_target, boundary, daemon, documents, event_sequence, target_change, value,
)
from firestore_webchannel_multi import remove, snapshot, write

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/listen-query.tsv"
ROOT = DATABASE + "/documents"
NESTED = ROOT + "/users/u"
ORDER = [{"field": {"fieldPath": "__name__"}, "direction": "ASCENDING"}]


def query_target(parent, structured, **options):
    query = {"parent": parent, "structuredQuery": structured}
    return {"database": DATABASE, "addTarget": {"targetId": 2, "query": query, **options}}


def initial(channel, names, profile, timestamp, number):
    rows = channel.until(lambda batch: any(
        boundary(row) or "error" in row or target_change(row) == ("REMOVE", [2]) for row in batch))
    assert event_sequence(rows) == [
        ("ADD", [2]), *(["documentChange"] * len(names)), ("CURRENT", [2]), ("NO_CHANGE", []),
    ], rows
    changes = documents(rows, "documentChange")
    assert [item["document"]["name"] for item in changes] == sorted(names), (rows, names)
    for change in changes:
        assert change["targetIds"] == [2] and not change.get("removedTargetIds"), change
        assert value(change["document"]) == str(number), change
        assert change["document"]["updateTime"] == timestamp, change
    current, end = [item["targetChange"] for item in rows[-2:]]
    for point in (current, end):
        assert base64.b64decode(point["resumeToken"], validate=True) and point["readTime"] == timestamp, point
    assert (current["resumeToken"] == end["resumeToken"]) == (profile == "strict"), rows
    return rows


def exercise(binary, reference, row, collection):
    profile, scope = row["Profile"], row["Scope"]
    parent = NESTED if scope == "nested" else ROOT
    selector = {"collectionId": collection}
    if scope == "group":
        selector["allDescendants"] = True
    if scope == "direct":
        selector = {}
    query = {} if scope == "all" else {"from": [selector]}
    if row["Order"] == "ascending":
        query["orderBy"] = ORDER
    options = {"absent": {}, "zero": {"expectedCount": 0}, "wrapper": {"expectedCount": {"value": "7"}}}
    target = query_target(parent, query, **options[row["Expected"]])
    other = ROOT + "/other/x"
    root = ROOT + "/" + collection
    nested = NESTED + "/" + collection
    matches = {
        "root": [root + "/b", root + "/a"],
        "nested": [nested + "/b", nested + "/a"],
        "group": [root + "/b", nested + "/a"],
        "all": [root + "/b", nested + "/a", other],
        "direct": [root + "/b", other],
    }[scope]
    unrelated = {
        "root": [other, nested + "/b"],
        "nested": [root + "/b", ROOT + "/users/ux/" + collection + "/b"],
        "group": [other, nested + "Suffix/b"],
        "all": [],
        "direct": [nested + "/b"],
    }[scope]
    selected = matches[:{"empty": 0, "single": 1, "many": len(matches)}[row["Initial"]]]
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        seeded = selected + unrelated
        timestamp = write(host, seeded, 2) if seeded else STAMP
        channel = Subscription(host, target)
        transcript = initial(channel, selected, profile, timestamp, 2)
        added = parent + "/" + collection + "/new"
        for number in (3, 8, None):
            at = write(host, [added], number)
            transcript.extend(snapshot(channel, profile, {2: added}, number, at))
        if unrelated:
            at = write(host, unrelated, 10)
            transcript.extend(snapshot(channel, profile, {}, None, at))
        remove(channel, 2)
        at = write(host, [other], 12)
        channel.forward(query_target(ROOT, {"from": [{"collectionId": "other"}]}))
        transcript.extend(initial(channel, [other], profile, at, 12))
        for message in transcript:
            if "targetChange" in message:
                message["targetChange"].pop("resumeToken", None)
        return transcript


def refusals(binary, reference, profile):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        simple = {"from": [{"collectionId": "items"}]}
        errors = [
            (query_target(1, simple), "query.parent must be a string"),
            (query_target(ROOT, False), "structuredQuery must be an object"),
            (query_target(ROOT, {"from": 1}), "from must be an array"),
            (query_target(ROOT, {"from": [1]}), "from elements must be objects"),
            (query_target(ROOT, {"from": [{"collectionId": False}]}), "from.collectionId must be a string"),
            (query_target(ROOT, {"from": [{"allDescendants": 1}]}), "from.allDescendants must be a boolean"),
            (query_target(ROOT, {"orderBy": False}), "orderBy must be an array"),
            (query_target(ROOT, {"orderBy": [False]}), "orderBy elements must be objects"),
            (query_target(ROOT, {"orderBy": [{"direction": "side"}]}), 'unknown order direction "side"'),
            (query_target(ROOT, {"orderBy": [{"field": False}]}), "field.fieldPath is required"),
            (query_target(ROOT, {**simple, "limit": -2147483649}), "limit must be an int32"),
            (query_target(ROOT, {**simple, "limit": 2147483648}), "limit must be an int32"),
            (query_target(ROOT, {**simple, "limit": True}), "limit must be an int32"),
            (query_target(ROOT, simple, expectedCount=True), "expectedCount must be an int32"),
            (query_target(ROOT, simple, documents=add_target()["addTarget"]["documents"]), "Payload isn't valid for request."),
            ({"database": DATABASE, "addTarget": {"query": False}}, "query must be an object"),
            ({"database": DATABASE, "addTarget": {"query": {"extra": True}}}, "Payload isn't valid for request."),
        ]
        for target, message in errors:
            rows = Subscription(host, target).until(bool)
            assert rows == [{"error": {"code": 400, "status": "INVALID_ARGUMENT", "message": message}}], (target, rows)
        mismatch = "query parent does not belong to the stream database"
        cases = [
            (query_target(ROOT.replace("(default)", "other"), simple), mismatch),
            (query_target(ROOT.replace("demo-webchannel-document", "demo-other"), simple), mismatch),
            (query_target("", simple), "invalid parent: "),
            (query_target("broken", simple), "invalid parent: broken"),
            (query_target(ROOT + "/items", simple), f'Document name "{ROOT}/items" lacks "/" at index {len(ROOT) + 6}.'),
            (query_target(ROOT, None), "query target requires a structured_query"),
            (query_target(ROOT, {"from": [{}, {}]}), "StructuredQuery.from cannot have more than one collection selector."),
            (query_target(ROOT, {"from": [{"collectionId": "a/b"}]}), 'Collection id "a/b" is invalid because it contains "/".'),
        ]
        for target, message in cases:
            channel = Subscription(host, target)
            rows = channel.until(bool)
            assert rows == [{"targetChange": {"targetChangeType": "REMOVE", "targetIds": [2],
                                              "cause": {"code": 3, "message": message}}}], (target, rows)
            channel.forward(query_target(ROOT, {"from": []}))
            initial(channel, [], profile, STAMP, 0)
        doc = NESTED + "/items/final"
        at = write(host, [doc], 17)
        for direction in (None, 0, 1, "DIRECTION_UNSPECIFIED", "ASCENDING"):
            order = {"field": {"fieldPath": "__name__"}, "direction": direction}
            channel = Subscription(host, query_target(ROOT, {"from": [], "orderBy": [order]}))
            initial(channel, [doc], profile, at, 17)
        for order in ([], [{"field": {"fieldPath": "__name__"}}]):
            channel = Subscription(host, query_target(NESTED, {
                "from": [{"collectionId": "items", "allDescendants": False}], "orderBy": order,
            }))
            initial(channel, [doc], profile, at, 17)
        channel.forward(query_target("broken", simple))
        duplicate = channel.until(bool)
        assert duplicate == [{"targetChange": {"targetChangeType": "REMOVE", "targetIds": [2],
                                                "cause": {"code": 6, "message": "Target ID already exists: 2"}}}], duplicate
        changed = write(host, [doc], 19)
        snapshot(channel, profile, {2: doc}, 19, changed)
        write(host, [ROOT + "/items/a"], 9)
        write(host, [ROOT + "/items/b"], 3)
        write(host, [ROOT + "/items/c"], 7)
        histories = []
        targets = [
            query_target(ROOT, {**simple, "limit": 1}),
            query_target(ROOT, simple, resumeToken="YQ=="),
            query_target(ROOT, {**simple, "orderBy": ORDER + ORDER}),
            query_target(ROOT, {**simple, "orderBy": [{"field": {"fieldPath": "__name__"}, "direction": 2}]}),
            query_target(ROOT, {**simple, "orderBy": [{"field": {"fieldPath": "__name__"}, "direction": "DESCENDING"}]}),
            query_target(ROOT, {**simple, "orderBy": [{"field": {"fieldPath": "n"}}]}),
            query_target(ROOT, {**simple, "limit": {"value": "2"}}),
            query_target(ROOT, {**simple, "limit": {}}),
            query_target(ROOT, {**simple, "limit": 2147483647}),
            query_target(ROOT, {**simple, "limit": -2147483648}),
        ]
        for target in targets:
            channel = Subscription(host, target)
            rows = channel.until(lambda batch: any(
                boundary(row) or "error" in row or target_change(row) == ("REMOVE", [2]) for row in batch))
            tokens = {}
            for row in rows:
                change = row.get("targetChange", {})
                if "resumeToken" in change:
                    token = change.pop("resumeToken")
                    assert base64.b64decode(token, validate=True)
                    change["resumeToken"] = tokens.setdefault(token, len(tokens))
            histories.append(rows)
        return histories


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    rng = random.Random(793)
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for i, row in enumerate(rows):
        collection = "items" if i == 0 else "items-" + rng.randbytes(rng.choice([3, 59, 60, 64, 96])).hex()
        actual = exercise(args.native.resolve(), False, row, collection)
        if args.reference:
            expected = exercise(args.reference.resolve(), True, row, collection)
            assert actual == expected, (row, actual, expected)
    for profile in ("emulator", "strict"):
        actual = refusals(args.native.resolve(), False, profile)
        if args.reference:
            expected = refusals(args.reference.resolve(), True, profile)
            assert len(actual) == len(expected)
            for i, (left, right) in enumerate(zip(actual, expected)):
                assert left == right, (profile, i, left, right)
    print(f"{len(rows)} query histories, {2 * len(actual)} extended targets, malformed requests and target-local refusals passed")


if __name__ == "__main__":
    main()
