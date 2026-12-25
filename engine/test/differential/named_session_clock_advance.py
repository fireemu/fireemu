"""Compare named-session relative clock advances and subsequent shared reads."""
import argparse
import csv
import datetime as dt
import pathlib

from appcheck_observation_time import daemon


def exercise(binary, reference, rows):
    stamp = "2026-02-01T08:00:00Z"
    now = dt.datetime(2026, 2, 1, 8)
    sessions = "/v1/sessions"
    targets = {"Named": "named-clock", "Missing": "missing-clock", "Deleted": "closed-clock"}
    readers = {"Default": "default", "Issuer": targets["Named"], "Sibling": "sibling"}
    payloads = {
        "Seconds": ({"seconds": 3}, 3000),
        "Millis": ({"millis": 125}, 125),
        "Both": ({"seconds": 2, "millis": 750}, 2000),
        "Absent": ({}, 0),
        "Negative": ({"seconds": -1}, 0),
    }
    with daemon(binary, stamp, reference, enabled=False) as request:
        for name in (targets["Named"], readers["Sibling"], targets["Deleted"]):
            status, payload = request(sessions, body={"name": name, "project": f"demo-{name}"}, control=True)
            assert status == 200, payload
        status, payload = request(f"{sessions}/{targets['Deleted']}", method="DELETE", control=True)
        assert status == 200, payload
        actual = []
        expected = []
        for row in rows:
            target, duration, reader = (row["Target"], row["Duration"], row["Reader"])
            body, delta = payloads[duration]
            status, response = request(f"{sessions}/{targets[target]}/clock:advance", body=body, control=True)
            if target != "Named":
                expected_status = 404
                message = f'NOT_FOUND : no session "{targets[target]}" (POST /v1/sessions creates one)'
            elif duration in ("Absent", "Negative"):
                expected_status = 400
                why = "seconds or millis required" if duration == "Absent" else "clock cannot advance by a negative duration"
                message = f"INVALID_ARGUMENT : {why}"
            else:
                expected_status = 200
                now += dt.timedelta(milliseconds=delta)

            fraction = f".{now.microsecond * 1000:09d}" if now.microsecond else ""
            clock = {"clock": f"{now:%Y-%m-%dT%H:%M:%S}{fraction}Z", "backwardsSets": 0, "running": False}
            expectation = clock if expected_status == 200 else {"error": {"code": expected_status, "message": message}}
            read_status, read = request(f"{sessions}/{readers[reader]}", control=True)
            actual.append((row, status, response, read_status, read.get("clock")))
            expected.append((row, expected_status, expectation, 200, clock))

    return actual, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/named-session-clock-advance.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    rust, expected = exercise(args.reference.resolve(), True, rows)
    assert rust == expected, [(want, got) for want, got in zip(expected, rust) if want != got]
    native, _ = exercise(args.native.resolve(), False, rows)
    assert native == rust, [(want, got) for want, got in zip(rust, native) if want != got]
    print(f"{len(rows)} named-session clock cases match")


if __name__ == "__main__":
    main()
