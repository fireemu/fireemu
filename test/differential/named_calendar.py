"""Compare shared clock actions through named sessions and read the clock from another session."""

import csv
from pathlib import Path
import sys

from appcheck_observation_time import PROJECT, daemon


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/named-calendar.tsv"
BASE = "/v1/sessions"
START = "2024-01-31T12:00:00Z"


def rejected_commands(request, rows):
    # Send exact bytes to distinguish an empty POST, a JSON null and malformed JSON.
    bodies = {"absent": None, "object": {}, "array": [], "null": b"null", "broken": b"{", "scalar": 42}
    sibling = BASE + "/sibling"
    before = request(sibling, control=True)[1]["clock"]
    replies = []
    for row in rows:
        action = "" if row["Action"] == "empty" else row["Action"]
        path = f"{BASE}/{row['Session']}/clock:{action}"
        response = request(path, method=row["Method"], body=bodies[row["Body"]], control=True)
        assert response[0] in (400, 404), (row, response)
        replies.append(response)
    assert request(sibling, control=True)[1]["clock"] == before
    return replies


def check_dispatch(request):
    clock = BASE + "/named/clock:"
    sibling = BASE + "/sibling"
    before = request(sibling, control=True)[1]["clock"]
    for method, action, body in (("GET", "advance", None), ("POST", "advanceX", {"seconds": 1})):
        response = request(clock + action, control=True, method=method, body=body)
        assert response == (404, {"error": {"code": 404, "message": "NOT_FOUND"}}), (method, action, response)
        assert request(sibling, control=True)[1]["clock"] == before

    # A running clock can move between the reply and the sibling read.
    for action, running in (("resume", True), ("freeze", False)):
        status, reply = request(clock + action, control=True, body={})
        assert status == 200 and reply["running"] is running, (action, reply)
        status, read = request(sibling, control=True)
        assert status == 200 and read["clock"]["running"] is running, (action, read)
        assert reply["backwardsSets"] == read["clock"]["backwardsSets"] == before["backwardsSets"]
        if not running:
            assert read["clock"] == reply, (reply, read)


def check_reset(request):
    session = BASE + "/default"
    before = request(session, control=True)[1]["clock"]
    response = request(session + "/reset", control=True, body={})
    assert response == (200, {"hooks": 2, "project": PROJECT, "reset": True, "scope": "default", "session": "default"}), response
    assert request(session, control=True)[1]["clock"] == before


def run(binary, reference, rows, rejected):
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
        results.extend(rejected_commands(request, rejected))
        check_reset(request)
        check_dispatch(request)
    with daemon(binary, "9999-12-31T23:59:59Z", reference, enabled=False) as request:
        status, reply = request(BASE + "/default/clock:advance", control=True, body={"seconds": 1})
        assert status == 200 and reply["clock"] == "nanos=253402300800000000000", reply
        check_reset(request)
    return results


if __name__ == "__main__":
    native, rust = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with TABLE.with_name("clock-dispatch.tsv").open(newline="") as stream:
        rejected = list(csv.DictReader(stream, delimiter="\t"))
    expected, actual = run(rust, True, rows, rejected), run(native, False, rows, rejected)
    assert len(expected) == len(actual) == len(rows) + len(rejected)
    differences = [(row, a, b) for row, a, b in zip(rows + rejected, expected, actual) if a != b]
    assert not differences, (len(differences), differences[:1])
    print(f"Matched {len(rows)} named calendar operations and shared clock readings plus {len(rejected)} rejected commands")
