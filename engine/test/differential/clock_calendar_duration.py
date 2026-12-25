"""Compare ISO duration advances and subsequent default session reads with Rust."""

import csv
from pathlib import Path
import random
import sys

from appcheck_observation_time import daemon


SESSION = "/v1/sessions/default"
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/clock-calendar-duration.tsv"
DATES = {"January": "2024-01-31T23:15:00.123456789Z", "Leap": "2024-02-29T09:30:00Z",
         "Gap": "2026-03-07T07:30:00Z", "Fold": "2026-10-31T05:30:00Z",
         "Epoch": "1969-12-31T23:59:59.999999999Z"}


def cases():
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            body = {"duration": row["Duration"], "allowBackwards": row["Rewind"] == "yes"}
            if row["Zone"] != "default":
                body["timeZone"] = row["Zone"]
            yield DATES[row["Date"]], body
    for duration in ("P", "PT", "PD", "P2", "P2D1Y", "P1M2M", "PT1.1S", "P2DT", "P+1D", "pt1s",
                     "P18446744073709551609Y", "P18446744073709551615Y", "P18446744073709551616Y", "PT18446744073709551615H", "P99999Y", "P4000001D",
                     "PT" + "0" * 61 + "S", "PT" + "0" * 62 + "S", "-P0D", 17):
        yield DATES["Leap"], {"duration": duration}
    for payload in ({"seconds": 1}, {"millis": None}, {"instant": "now", "seconds": 0, "timeZone": "UTC"},
                    {"to": "startOfDay"}, {"timeZone": "Mars/Base"}, {"timeZone": False},
                    {"timeZone": ""}, {"timeZone": "UTC\x00"}, {"timeZone": "Z" * 64}, {"timeZone": "Z" * 65}, {"timeZone": None}):
        yield DATES["Leap"], {"duration": "PT1S", **payload}
    yield DATES["Leap"], {"timeZone": "UTC"}
    yield "2011-12-29T22:00:00Z", {"duration": "P1D", "timeZone": "Pacific/Apia"}
    yield "2024-10-04T15:45:00Z", {"duration": "P1D", "timeZone": "Australia/Lord_Howe"}
    yield "2026-03-07T18:00:00Z", {"duration": "P1D", "timeZone": "America/New_York"}
    yield "2026-03-07T18:00:00Z", {"duration": "PT24H", "timeZone": "America/New_York"}
    rng = random.Random(793)
    for _ in range(32):
        parts = "".join(f"{rng.randrange(20)}{unit}" for unit in "YMWD")
        clock = "".join(f"{rng.randrange(100)}{unit}" for unit in "HMS")
        sign = rng.choice(["", "-"])
        yield rng.choice(list(DATES.values())), {"duration": f"{sign}P{parts}T{clock}", "allowBackwards": True,
                                               "timeZone": rng.choice(["UTC", "Pacific/Auckland", "America/New_York"])}
    yield "9999-12-31T23:59:59Z", {"duration": "PT1S"}
    yield "0001-01-01T00:00:00Z", {"duration": "-P1D", "allowBackwards": True}


def exercise(binary, reference, inputs):
    results = []
    with daemon(binary, DATES["January"], reference, enabled=False) as request:
        for stamp, body in inputs:
            status, result = request(SESSION + "/clock:set", control=True, body={"instant": stamp, "allowBackwards": True})
            assert status == 200, (stamp, result)
            move = request(SESSION + "/clock:advance", body=body, control=True)
            status, session = request(SESSION, control=True)
            assert status == 200, session
            clock = session["clock"]
            if move[0] != 200:
                assert clock["clock"] == stamp, (body, move, clock)
            results.append((move, clock))
    return results


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    inputs = list(cases())
    rust = exercise(reference, True, inputs)
    actual = exercise(native, False, inputs)
    for case, expected, observed in zip(inputs, rust, actual):
        assert expected == observed, (case, expected, observed)
    print(f"Matched {len(inputs)} calendar duration responses and subsequent session clocks")


if __name__ == "__main__":
    main()
