"""Compare shared clock actions through named sessions and read the clock from another session."""

import csv
from pathlib import Path
import sys

from appcheck_observation_time import daemon


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/named-calendar.tsv"
BASE = "/v1/sessions"
START = "2024-01-31T12:00:00Z"


def run(binary, reference, rows):
    results = []
    with daemon(binary, START, reference, enabled=False) as request:
        for name in ("named", "sibling", "deleted"):
            status, reply = request(BASE, control=True, body={"name": name, "project": "demo-" + name})
            assert status == 200, reply
        assert request(BASE + "/deleted", control=True, method="DELETE")[0] == 200
        for row in rows:
            target = BASE + "/" + row["Session"]
            reader = target if row["Read"] == "self" else BASE + "/" + row["Read"]
            before = request(reader, control=True)[1]["clock"]
            action = row["Action"]
            move = {"allowBackwards": row["Allow"] == "yes", "timeZone": "America/New_York"}
            if action == "advance":
                move["duration"] = {"earlier": "-P1D", "later": "P1M", "invalid": "P"}[row["Mode"]]
            else:
                move["to"] = {"earlier": "startOfYear", "later": "startOfNextMonth", "invalid": "startOfWeek"}[row["Mode"]]
            if row["Preview"] == "yes":
                move = {"action": action, "move": move}
                action = "preview"
            response = request(target + "/clock:" + action, control=True, body=move)
            status, reply = request(reader, control=True)
            assert status == 200, reply
            if response[0] != 200 or action == "preview":
                assert before == reply["clock"], (row, before, reply)
            results.append((response, reply["clock"]))
    return results


if __name__ == "__main__":
    native, rust = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    expected, actual = run(rust, True, rows), run(native, False, rows)
    differences = [(row, a, b) for row, a, b in zip(rows, expected, actual) if a != b]
    assert not differences, (len(differences), differences[:1])
    print(f"Matched {len(rows)} named calendar operations and shared clock readings")
