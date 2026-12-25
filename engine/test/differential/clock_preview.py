"""Compare proposed clock moves and verify that preview never publishes a move."""

import csv
from pathlib import Path
import sys

from appcheck_observation_time import daemon
from clock_calendar_duration import SESSION

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/clock-preview.tsv"
DATES = {"January": "2024-01-31T00:00:00Z", "Leap": "2024-02-29T00:00:00Z", "Epoch": "1969-12-31T00:00:00Z"}


def cases():
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            stamp = DATES[row["Date"]]
            action = row["Action"]
            move = {"allowBackwards": row["Rewind"] == "yes"}
            index = ("earlier", "same", "later").index(row["Direction"])
            if row["Form"] == "calendar":
                move["duration"] = ("-P1D", "P0D", "P1D")[index]
                if action != "advance":
                    move["to"] = "startOfDay"
            elif action == "advance":
                move["seconds"] = index - 1
            else:
                move["instant"] = ("1960-01-01T00:00:00Z", stamp, "2030-01-01T00:00:00Z")[index]
            yield stamp, {"action": action, "move": move}
    yield "1970-01-01T00:00:00.000999999Z", {"action": "advance", "move": {"millis": 9223372036854775807}}
    yield "9999-12-31T23:59:59.999Z", {"action": "advance", "move": {"millis": 1}}
    for request in ({}, {"action": "freeze"}, {"action": "set"}, {"action": "advanceTo", "move": []}):
        yield DATES["Leap"], request
    for action, moves in (
        ("advance", [{}, {"millis": 1}, {"seconds": 1, "millis": 2}, {"seconds": False, "millis": 2},
                     {"duration": "P1D", "seconds": 1}, {"seconds": -1, "allowBackwards": True}, {"millis": -1}, {"seconds": 300000000000}, {"millis": "1"}]),
        ("set", [{}, {"instant": "bad"}, {"instant": "1970-01-01T00:00:00Z"},
                 {"instant": "1970-01-01T00:00:00Z", "allowBackwards": False}, {"instant": "1970-01-01T00:00:00Z", "allowBackwards": 1}, {"to": "endOfMonth"}, {"to": "startOfYear", "allowBackwards": True}]),
        ("advanceTo", [{"instant": "1970-01-01T00:00:00Z", "allowBackwards": True}, {"to": "bad"}]),
    ):
        for move in moves:
            yield DATES["January"], {"action": action, "move": move}


def run(binary, reference, inputs, preview):
    results = []
    with daemon(binary, DATES["January"], reference, enabled=False) as request:
        for stamp, body in inputs:
            status, result = request(SESSION + "/clock:set", control=True, body={"instant": stamp, "allowBackwards": True})
            assert status == 200, result
            before = request(SESSION, control=True)
            if preview:
                response = request(SESSION + "/clock:preview", control=True, body=body)
            else:
                response = request(SESSION + "/clock:" + body["action"], control=True, body=body["move"])
            after = request(SESSION, control=True)
            assert before[0] == after[0] == 200
            if preview or response[0] != 200:
                assert before[1]["clock"] == after[1]["clock"], (body, before, after)
            results.append((response, after[1]["clock"]))
    return results


def modes(binary, reference):
    results = []
    with daemon(binary, DATES["January"], reference, enabled=False) as request:
        previous = ("2024-01-31T00:00:00", 0)
        for action, body in (("freeze", {}), ("resume", {"syncToRealTime": 1}), ("resume", {"allowBackwards": None}),
                             ("resume", {}), ("freeze", {})):
            status, result = request(SESSION + "/clock:" + action, control=True, body=body)
            if status == 200:
                instant = result.pop("clock")
                assert instant.endswith("Z"), instant
                whole, _, fraction = instant[:-1].partition(".")
                current = (whole, int(fraction.ljust(9, "0")))
                assert current >= previous, instant
                previous = current
            results.append((status, result))
            if action == "resume" and status == 200:
                code, proposed = request(SESSION + "/clock:preview", control=True,
                                         body={"action": "advance", "move": {"seconds": 86400}})
                assert code == 200 and proposed["running"] and proposed["clock"].startswith("2024-02-01T"), proposed
    return results


def extended_roundtrip(binary, reference):
    stamp = "9999-12-31T23:59:59Z"
    results = []
    with daemon(binary, stamp, reference, enabled=False) as request:
        def post(op, payload):
            return request(SESSION + "/" + op, body=payload, control=True)

        status, result = post("clock:resume", {"syncToRealTime": True})
        prefix = f"INVALID_ARGUMENT : clock would move backwards from {stamp} to "
        assert status == 400 and result["error"]["message"].startswith(prefix), (status, result)
        assert result["error"]["message"].endswith("Z")
        results.append(post("clock:advance", {"seconds": 1}))
        status, capture = post("snapshots", {"name": "wide"})
        assert status == 200 and capture["name"] == "wide" and capture["clock"] == "", capture
        results.append(post("clock:advance", {"duration": "-PT1S", "allowBackwards": True}))
        results.append(post("snapshots/wide:restore", {}))
        results.append(request(SESSION, control=True)[1]["clock"])
    return results


def native_limit(binary):
    with daemon(binary, "1970-01-01T00:00:00.001Z", False, enabled=False) as request:
        before = request(SESSION, control=True)
        delta = {"millis": 9223372036854775807}
        for op, body in (("preview", {"action": "advance", "move": delta}), ("advance", delta)):
            status, result = request(SESSION + "/clock:" + op, control=True, body=body)
            assert status == 400 and result["error"]["message"].endswith("outside the configured runtime range"), result
            assert request(SESSION, control=True) == before


if __name__ == "__main__":
    native, rust = (Path(arg).resolve() for arg in sys.argv[1:])
    inputs = list(cases())
    for preview in (True, False):
        selected = inputs if preview else [row for row in inputs if isinstance(row[1].get("move"), dict)]
        expected = run(rust, True, selected, preview)
        actual = run(native, False, selected, preview)
        differences = [(case, a, b) for case, a, b in zip(selected, expected, actual) if a != b]
        assert not differences, (len(differences), differences[:2])
        print(f"Matched {len(selected)} clock {'previews' if preview else 'moves'} and subsequent readings")
    expected, actual = modes(rust, True), modes(native, False)
    assert expected == actual, (expected, actual)
    print(f"Matched {len(expected)} freeze and resume responses")
    expected, actual = extended_roundtrip(rust, True), extended_roundtrip(native, False)
    assert expected == actual, (expected, actual)
    print("Matched extended snapshot clock, rewind and restoration")
    native_limit(native)
