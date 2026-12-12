"""Compare scheduled handler failure chains at the second before and on each retry deadline."""
from contextlib import closing
import csv
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import tempfile
from urllib.parse import urlsplit

from functions_retry_idle import ROOT, SESSION, call, sample, wait_for

BACKOFF = {
    "default": {},
    "zeroMin": dict(minBackoffSeconds=0, maxBackoffSeconds=5),
    "zeroMax": dict(minBackoffSeconds=2, maxBackoffSeconds=0),
    "linear": dict(minBackoffSeconds=2, maxBackoffSeconds=60, maxDoublings=1),
    "zeroPair": dict(minBackoffSeconds=0, maxBackoffSeconds=0, maxDoublings=0),
    "capped": dict(minBackoffSeconds=2, maxBackoffSeconds=3, maxDoublings=3),
}


def fixture(rows):
    source = ['const {onSchedule} = require("firebase-functions/v2/scheduler");']
    for i, row in enumerate(rows):
        options = dict(schedule="0 0 1 1 *", timeZone="UTC", retryCount=int(row["Count"]),
                       maxRetrySeconds=int(row["Window"]), **BACKOFF[row["Backoff"]])
        source.append(f'exports.job{i} = onSchedule({json.dumps(options)}, () => {{ throw Error("scheduled failure"); }});')
    return "\n".join(source)


def exercise(info, root, rows):
    with closing(HTTPConnection(urlsplit(info["controlUrl"]).netloc, timeout=10)) as connection:
        return run_chain(connection, info["controlToken"], root, rows)


def run_chain(connection, token, root, rows):
    def control(path, method="GET", payload=None):
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        body = json.dumps(payload).encode() if payload is not None else None
        connection.request(method, SESSION + path, body, headers)
        with connection.getresponse() as response:
            reply = json.loads(response.read())
            assert response.status == 200, (path, reply)
            return reply

    def command(path, body):
        control(path, "POST", body)

    def status():
        return control("/functions")

    def history():
        return control("/functions/history")["history"]

    def advance(seconds):
        command("/clock:advance", {"seconds": seconds})

    total = 0
    results = []
    for i, row in enumerate(rows):
        command(f"/functions/job{i}:run", {})
        if row["Backoff"] == "zeroMin":
            wait_for(lambda: len(history()) >= total + 1, (root.name, row, "first attempt"))
            advance(1)
            wait_for(lambda: len(history()) >= total + 2, (root.name, row, "immediate retry"))
            assert [item["attempt"] for item in history()[-2:]] == [1, 2]
            assert status()["deadLettered"] == i + 1
            results.append([0, 0])
            total += 2
            continue
        count = int(row["Count"])
        limit = int(row["Window"])
        delays = {"zeroMax": [2, 2, 2, 2], "default": [5, 10, 20, 40], "linear": [2, 4, 6, 8],
                  "zeroPair": [5, 10, 20, 40], "capped": [2, 3, 3, 3]}[row["Backoff"]]
        elapsed = 0
        times = []
        for attempt in range(1, 6):
            total += 1
            wait_for(lambda: len(history()) >= total, (root.name, row, attempt))
            last = history()[-1]
            assert last["function"] == f"job{i}" and last["attempt"] == attempt, last
            times.append(elapsed)
            state = status()
            delay = delays[attempt - 1] if attempt <= len(delays) else 60
            retry = attempt <= count or elapsed + delay <= limit
            assert (state["retryWaiting"], state["deadLettered"]) == (int(retry), i + int(not retry)), (
                root.name, row, attempt, state["retryWaiting"], state["deadLettered"])
            if not retry:
                break
            advance(delay - 1)
            assert status()["retryWaiting"] == 1 and len(history()) == total, (root.name, row, attempt, "early")
            advance(1)
            elapsed += delay
        results.append(times)
    return results


def late(info, root, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = info["controlToken"]
    code, _, _ = call(control, SESSION + "/clock:advance", token, method="POST", payload={"seconds": 63})
    assert code == 200

    def settled():
        _, _, state = call(control, SESSION + "/functions", token)
        return state["retryWaiting"] + state["deadLettered"] == 1

    wait_for(settled, root.name)
    _, _, state = call(control, SESSION + "/functions", token)
    return state["retryWaiting"], state["deadLettered"]


def main(native, rust, sdk):
    row = {"Count": "0", "Window": "5", "Backoff": "default"}
    source = fixture([row]).replace("0 0 1 1 *", "1 8 * * *")
    with tempfile.TemporaryDirectory() as folder:
        delayed = [sample(cli, ref, sdk, Path(folder) / label, "strict", [], source, late)
                   for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
        assert delayed == [(0, 1), (0, 1)], delayed
    with (ROOT / "verification/pict/functions-schedule-retry.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("strict", "emulator"):
        rows = [row for row in table if row["Profile"] == profile]
        rows.extend(dict(Count="1", Window="0", Backoff=key) for key in (("zeroMin", "zeroMax") if profile == "emulator" else ("zeroMin",)))
        with tempfile.TemporaryDirectory() as folder:
            observed = [sample(cli, ref, sdk, Path(folder) / label, profile, rows, fixture(rows), exercise)
                        for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
            assert observed[0] == observed[1], observed
        print(profile, len(rows), "scheduled retry chains match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
