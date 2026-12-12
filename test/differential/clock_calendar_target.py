"""Compare calendar anchors, failures and subsequent clock readings on both move endpoints."""

import csv
from pathlib import Path
import sys

from appcheck_observation_time import daemon
from clock_calendar_duration import DATES, SESSION

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/clock-calendar-target.tsv"
STAMPS = dict(DATES, December="2024-12-31T12:34:56Z")


def cases():
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            body = {"to": row["Anchor"], "allowBackwards": row["Rewind"] == "yes"}
            if row["Zone"] != "default":
                body["timeZone"] = row["Zone"]
            if row["Duration"] != "none":
                body["duration"] = row["Duration"]
            yield STAMPS[row["Date"]], row["Action"], body
    for action in ("set", "advanceTo"):
        for body in ({"to": 1}, {"to": "startOfWeek"}, {"to": None, "duration": "P1D"}, {"timeZone": "UTC"},
                     {"to": "endOfYear", "duration": None}, {"to": "startOfMonth", "instant": None},
                     {"to": "endOfMonth", "timeZone": "Missing"}, {"to": "bad", "duration": "P"}):
            yield STAMPS["January"], action, body
        yield STAMPS["January"], action, {"to": "startOfDay", "allowBackwards": 1}
        yield "9998-12-23T12:00:00Z", action, {"to": "startOfNextMonth"}
        yield "9999-12-23T12:00:00Z", action, {"to": "startOfNextMonth", "timeZone": "Asia/Tokyo"}
        yield "9999-12-31T23:59:59Z", action, {"to": "startOfNextMonth"}
        yield "0001-01-01T00:00:00Z", action, {"to": "startOfYear"}
        yield "2026-03-08T07:30:00Z", action, {"to": "endOfDay", "timeZone": "America/New_York"}
        yield "2011-12-29T22:00:00Z", action, {"to": "startOfDay", "duration": "P1D", "timeZone": "Pacific/Apia"}


def exercise(binary, reference, inputs):
    results = []
    with daemon(binary, STAMPS["January"], reference, enabled=False) as request:
        for stamp, action, body in inputs:
            status, result = request(SESSION + "/clock:set", control=True, body={"instant": stamp, "allowBackwards": True})
            assert status == 200, (stamp, result)
            move = request(SESSION + "/clock:" + action, body=body, control=True)
            status, session = request(SESSION, control=True)
            assert status == 200, session
            clock = session["clock"]
            if move[0] != 200:
                assert clock["clock"] == stamp, (body, move, clock)
            results.append((move, clock))
    return results


if __name__ == "__main__":
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    inputs = list(cases())
    rust = exercise(reference, True, inputs)
    actual = exercise(native, False, inputs)
    mismatches = [(case, expected, observed) for case, expected, observed in zip(inputs, rust, actual) if expected != observed]
    assert not mismatches, (len(mismatches), mismatches[:2])
    print(f"Matched {len(inputs)} calendar targets and subsequent session clocks")
