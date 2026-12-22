"""Exercise Firestore target ID ownership and refusal order on public Listen streams."""

import csv
from pathlib import Path
import random
import sys

from firestore_webchannel_capacity import LIMIT_MESSAGE, batch, grpc
from firestore_webchannel_document import DATABASE, Subscription, add_target, daemon, event_sequence, target_change

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/listen-ids.tsv"
MIXED = "an explicit target_id cannot follow a server-assigned one on this stream"
NEGATIVE = "target_id must not be negative"


def requests_for(row):
    history = row["History"]
    first = {"removeTarget": 1}
    if history == "full":
        requests = [add_target(i) for i in range(1, 1001)]
    elif history == "fullAuto":
        requests = [add_target(i) for i in range(2, 1001)] + [add_target(0)]
    else:
        requests = {
            "empty": [],
            "explicit": [add_target(1)],
            "assigned": [add_target(0)],
            "released": [add_target(0), first],
            "remaining": [add_target(0), add_target(0), first],
            "gap": [add_target(2), add_target(0), add_target(0), first],
        }[history]
    requested = row["Requested"]
    item = add_target({"omitted": 0, "zero": 0, "first": 1, "fresh": 1001,
                       "max": 2147483647, "negative": -1}[requested])
    if requested == "omitted":
        del item["addTarget"]["targetId"]
    if row["Count"] != "absent":
        item["addTarget"]["expectedCount"] = {"valid": {"value": "2"}, "invalid": "bad"}[row["Count"]]
    if row["Kind"] == "missing":
        del item["addTarget"]["documents"]
    # A local rejection preserves the original target and leaves the lowest gap available.
    return requests + [item, first, add_target(0)]


def expected(requests, strict):
    active = {}
    events = []
    for request in requests:
        if "removeTarget" in request:
            key = request["removeTarget"]
            if key in active:
                del active[key]
                events.append(("REMOVE", key))
            continue
        target = request["addTarget"]
        if target.get("expectedCount") == "bad":
            return events, (3, "expectedCount must be an int32")
        key = target.get("targetId", 0)
        if key < 0:
            return events, (3, NEGATIVE)
        if key and strict and any(active.values()):
            return events, (3, MIXED)
        automatic = key == 0
        if automatic:
            key = min(set(range(1, len(active) + 2)).difference(active))
        if key in active:
            events.append(("REMOVE", key, 6, f"Target ID already exists: {key}"))
        elif len(active) == 1000:
            return events, (8, LIMIT_MESSAGE)
        elif "documents" not in target:
            events.append(("REMOVE", key, 3, "target without target_type"))
        else:
            active[key] = automatic
            events.extend([("ADD", key), ("CURRENT", key), ("NO_CHANGE", 0)])
    return events, (0, "")


def webchannel(host, requests, want):
    channel = Subscription(host, requests[0])
    rows = []
    if len(requests) > 1:
        # All multi-request histories begin with either an accepted document or an immediate refusal.
        rows = channel.until(lambda group: len(group) >= 3 or any(
            "error" in x or "cause" in x.get("targetChange", {}) for x in group))
    if not any("error" in item for item in rows):
        start = 1
        # Leave the final registration and any refusal together in one unacknowledged batch.
        while start + 32 < len(requests) - 4:
            batch(channel, requests[start:start + 32])
            group = channel.until(lambda reply: len(reply) >= 96 or any("error" in x for x in reply))
            assert len(group) == 96, (start, group[-2:])
            rows.extend(group)
            start += 32
        if start < len(requests):
            batch(channel, requests[start:])
        count = len(want[0]) + int(bool(want[1][0]))
        rows.extend(channel.until(lambda reply: len(rows) + len(reply) >= count or any("error" in x for x in reply)))
    status = (0, "")
    if "error" in rows[-1]:
        error = rows.pop()["error"]
        assert error["code"] in (400, 429), error
        code = {400: (3, "INVALID_ARGUMENT"), 429: (8, "RESOURCE_EXHAUSTED")}[error["code"]]
        assert error["status"] == code[1], error
        status = (code[0], error["message"])
    events = []
    for item in rows:
        kind, ids = target_change(item)
        event = (kind, *ids) if ids else (kind, 0)
        cause = item["targetChange"].get("cause")
        if cause:
            event += (cause["code"], cause["message"])
        events.append(event)
    return events, status


def check(host, row):
    requests = requests_for(row)
    want = expected(requests, row["Profile"] == "strict")
    actual = grpc(host, requests) if row["Transport"] == "grpc" else webchannel(host, requests, want)
    assert actual == want, (row, actual[0][-6:], actual[1], want[0][-6:], want[1])


def check_json_ids(host, strict):
    # A missing type receives the lowest free ID for the removal without reserving that ID.
    follow = add_target(1)
    want = expected([{"addTarget": {}}, follow], strict)
    for missing in ({"documents": None}, {"query": None}, {"documents": None, "query": None}):
        assert webchannel(host, [{"database": DATABASE, "addTarget": missing}, follow], want) == want, missing
    cases = [(None, 0), ("-0", 0), ("+0000001", 1), ("2147483647", 2147483647),
             (-2147483648, -2147483648), ("-2147483648", -2147483648),
             ({}, 0), ({"value": {"value": "00002"}}, 2), ({"value": None}, 0)]
    invalid = [2147483648, -2147483649, "2147483648", "-2147483649", "1.2", "", " 2", False, 1.5, []]
    for key in ("targetId", "removeTarget", "expectedCount"):
        def change(value):
            if key == "removeTarget":
                return {key: value}
            item = add_target(0)
            item["addTarget"][key] = value
            return item

        prefix = [add_target(2), add_target(0)]
        for raw, parsed in cases + [(raw, None) for raw in invalid]:
            if parsed is None:
                want = expected(prefix, strict)[0], (3, f"{key} must be an int32")
            else:
                want = expected(prefix + [change(parsed), add_target(0)], strict)
            actual = webchannel(host, prefix + [change(raw), add_target(0)], want)
            assert actual == want, (key, raw, strict, actual, want)


def check_count_resume(host):
    invalid = add_target("bad")
    invalid["addTarget"]["expectedCount"] = "bad"
    want = [], (3, "targetId must be an int32")
    assert webchannel(host, [invalid], want) == want
    first = Subscription(host, add_target(2))
    initial = first.until(lambda rows: len(rows) >= 3 or any("error" in x for x in rows))
    target = add_target(0)
    target["addTarget"].update(resumeToken=initial[-1]["targetChange"]["resumeToken"], expectedCount=1)
    resumed = Subscription(host, target)
    rows = resumed.until(lambda group: len(group) >= 4 or any("error" in x for x in group))
    assert event_sequence(rows) == [("ADD", [1]), ("NO_CHANGE", []), ("CURRENT", [1]), ("NO_CHANGE", [])], rows


def check_gaps(host, strict):
    # A large explicit ID must not alias the last occupancy byte, even at maximum capacity.
    requests = [add_target(i) for i in range(1, 999)] + [add_target(1001), add_target(0)]
    want = expected(requests, strict)
    assert grpc(host, requests) == want
    assert webchannel(host, requests, want) == want
    rng = random.Random(793)
    for _ in range(8):
        keys = rng.sample(range(1, 16), 10) + [rng.randrange(1000, 2147483648)]
        requests = [add_target(i) for i in keys]
        requests.extend({"removeTarget": i} for i in rng.sample(keys, 4))
        requests.extend(add_target(0) for _ in range(8))
        want = expected(requests, strict)
        assert grpc(host, requests) == want, keys
        assert webchannel(host, requests, want) == want, keys


def exercise(binary, reference, rows):
    for profile in ("strict", "emulator"):
        with daemon(Path(binary).resolve(), profile, reference) as ready:
            host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
            for row in rows:
                if row["Profile"] == profile:
                    check(host, row)
            check_json_ids(host, profile == "strict")
            check_gaps(host, profile == "strict")
            check_count_resume(host)
    print(f"{len(rows)} Listen ID histories, ProtoJSON boundaries and seeded gaps matched for {Path(binary).name}", flush=True)


def main():
    with TABLE.open(newline="") as source:
        rows = list(csv.DictReader(source, delimiter="\t"))
    if len(sys.argv) == 3:
        exercise(sys.argv[2], True, rows)
    exercise(sys.argv[1], False, rows)


if __name__ == "__main__":
    main()
