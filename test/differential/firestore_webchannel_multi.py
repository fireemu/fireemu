"""Compare ordered multi-target CI=1 snapshots over the public Firestore listener."""
import argparse
import base64
import csv
import json
import random
from pathlib import Path

from firestore_webchannel_document import (
    DATABASE, DOCUMENT, STAMP, Subscription, add_target, boundary, daemon, request, target_change,
)

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/wc-target-order.tsv"
ORDERS = {
    "descending": (9, 2),
    "ascending": (2, 9),
    "extremes": (2147483647, 1, 7),
    "capacity": random.Random(793).sample(range(100, 2147483647), 64),
}


def write(host, names, number):
    writes = [{"delete": name} if number is None else
              {"update": {"name": name, "fields": {"n": {"integerValue": str(number)}}}}
              for name in dict.fromkeys(names)]
    status, _, body = request(host, "POST", f"/v1/{DATABASE}/documents:commit", json.dumps({"writes": writes}))
    assert status == 200, (status, body)
    return json.loads(body)["commitTime"]


def snapshot(channel, profile, active, number, read_time, adding=None):
    rows = channel.until(lambda messages: any(boundary(row) or "error" in row for row in messages))
    assert boundary(rows[-1]), rows
    expected = []
    if adding is not None:
        expected.append(("ADD", [adding]))
    for target_id, name in sorted(active.items()):
        if number is None:
            expected.append(("delete", [target_id], name))
        else:
            expected.append(("change", [target_id], name, str(number)))
    if adding is not None:
        expected.append(("CURRENT", [adding]))
    expected.append(("NO_CHANGE", []))

    events = []
    for row in rows:
        if "documentChange" in row:
            change = row["documentChange"]
            doc = change["document"]
            assert change.get("removedTargetIds", []) == [], change
            assert ("removedTargetIds" in change) == (profile == "emulator"), change
            assert doc["updateTime"] == read_time, doc
            events.append(("change", change["targetIds"], doc["name"], doc["fields"]["n"]["integerValue"]))
        elif "documentDelete" in row:
            deletion = row["documentDelete"]
            assert deletion["readTime"] == read_time, deletion
            events.append(("delete", deletion["removedTargetIds"], deletion["document"]))
        else:
            events.append(target_change(row))
    assert events == expected, (events, expected)
    end = rows[-1]["targetChange"]
    assert end["readTime"] == read_time and base64.b64decode(end["resumeToken"], validate=True), end
    assert ("targetIds" in end) == ("targetChangeType" in end) == (profile == "emulator"), end
    if adding is not None:
        current = rows[-2]["targetChange"]
        assert current["readTime"] == read_time, current
        assert (current["resumeToken"] == end["resumeToken"]) == (profile == "strict"), rows
    return rows


def remove(channel, target_id):
    channel.forward({"removeTarget": target_id})
    rows = channel.until(bool)
    assert rows == [{"targetChange": {"targetChangeType": "REMOVE", "targetIds": [target_id]}}], rows


def exercise(binary, reference, row):
    profile = row["Profile"]
    ids = ORDERS[row["Order"]]
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        active = {}
        transcript = []
        for index, target_id in enumerate(ids):
            name = DOCUMENT if row["Documents"] == "same" else DOCUMENT + str(index)
            active[target_id] = name
            target = add_target(target_id, name)
            if index == 0:
                channel = Subscription(host, target)
            else:
                channel.forward(target)
            transcript.extend(snapshot(channel, profile, {}, None, STAMP, target_id))

        names = list(active.values())
        created = write(host, names, 1)
        transcript.extend(snapshot(channel, profile, active, 1, created))
        if row["Lifecycle"] != "keep":
            remove(channel, ids[0])
            name = active.pop(ids[0])
            if row["Lifecycle"] != "remove":
                replacement = ids[0] if row["Lifecycle"] == "readd" else 12
                active[replacement] = name
                channel.forward(add_target(replacement, name))
                transcript.extend(snapshot(channel, profile, {replacement: name}, 1, created, replacement))

        updated = write(host, names, 7)
        transcript.extend(snapshot(channel, profile, active, 7, updated))
        unrelated = write(host, [DOCUMENT + "-unwatched"], 17)
        transcript.extend(snapshot(channel, profile, {}, None, unrelated))
        deleted = write(host, names, None)
        transcript.extend(snapshot(channel, profile, active, None, deleted))

        # Compare the complete messages except for the opaque, implementation-specific tokens.
        for message in transcript:
            if "targetChange" in message:
                message["targetChange"].pop("resumeToken", None)
        return transcript


def check_silence(binary, reference, profile):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        channel = Subscription(host, add_target(9))
        snapshot(channel, profile, {}, None, STAMP, 9)
        channel.forward(add_target(2))
        snapshot(channel, profile, {}, None, STAMP, 2)
        created = write(host, [DOCUMENT], 1)
        initial = snapshot(channel, profile, {2: DOCUMENT, 9: DOCUMENT}, 1, created)
        prior = initial[-1]["targetChange"]["resumeToken"]

        other = DOCUMENT.replace("(default)", "other")
        status, _, body = request(host, "PATCH", "/v1/" + other, '{"fields":{"n":{"integerValue":"3"}}}')
        assert status == (200 if profile == "emulator" else 404), (status, body)
        status, _, body = request(host, "DELETE", "/v1/" + DOCUMENT + "-missing")
        assert status == 200, (status, body)
        status, _, body = request(host, "PATCH", "/v1/" + DOCUMENT, '{"fields":{"n":{"integerValue":"1"}}}')
        assert status == 200, (status, body)
        assert not channel.poll()

        resumed = add_target(4)
        resumed["addTarget"]["resumeToken"] = prior
        channel.forward(resumed)
        rows = channel.until(lambda messages: any(target_change(row) == ("CURRENT", [4]) for row in messages)
                             and boundary(messages[-1]))
        assert [target_change(row) for row in rows] == [
            ("ADD", [4]), ("NO_CHANGE", []), ("CURRENT", [4]), ("NO_CHANGE", []),
        ], rows
        assert rows[1]["targetChange"]["resumeToken"] == prior, rows
        for target_id in (2, 4, 9):
            remove(channel, target_id)
        write(host, [DOCUMENT], 2)
        assert not channel.poll()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            actual = exercise(args.native.resolve(), False, row)
            if args.reference is not None:
                expected = exercise(args.reference.resolve(), True, row)
                assert actual == expected, (row, actual, expected)
            print(" ".join(row.values()))
    for profile in ("emulator", "strict"):
        check_silence(args.native.resolve(), False, profile)
        if args.reference is not None:
            check_silence(args.reference.resolve(), True, profile)


if __name__ == "__main__":
    main()
