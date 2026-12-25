"""Read actual retry schedules after consecutive failures with the virtual task clock."""

import base64
import csv
import json
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
import sys
import tempfile

from functions_retry_idle import PROJECT, ROOT, SESSION, call, sample, wait_for

FIXTURE = """
const {onTaskDispatched} = require("firebase-functions/v2/tasks");
exports.queue = onTaskDispatched({
    retryConfig: {maxAttempts: 20, minBackoffSeconds: MINIMUM, maxBackoffSeconds: MAXIMUM, maxDoublings: 1}
}, () => { throw new Error("scheduled retry"); });
"""


def observe(info, root, case):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    tasks = "http://" + info["environment"]["CLOUD_TASKS_EMULATOR_HOST"]
    path = f"/projects/{PROJECT}/locations/us-central1/queues/queue/tasks"
    task = {"name": path[1:] + "/job", "httpRequest": {"body": base64.b64encode(b'{"data":{}}').decode()}}
    code, _, created = call(tasks, path, None, method="POST", payload={"task": task})
    assert code == 200, created
    now = datetime.fromisoformat("2026-02-01T08:00:00+00:00")
    gaps = []

    def scheduled():
        code, _, body = call(tasks, path + "/job", None)
        assert code == 200, body
        due = datetime.fromisoformat(body["scheduleTime"].replace("Z", "+00:00"))
        if due <= now:
            return False
        gaps.append((due - now).total_seconds())
        return True

    for attempt in range(1, 19):
        wait_for(scheduled, (case, attempt))
        seconds = int(gaps[-1])
        assert seconds == gaps[-1] and seconds > 0, gaps
        code, _, body = call(control, SESSION + "/clock:advance", info["controlToken"], method="POST",
                             payload={"seconds": seconds})
        assert code == 200, body
        now += timedelta(seconds=seconds)
    return gaps


def main(native, rust, sdk):
    with (ROOT / "verification/pict/functions-retry-gaps.tsv").open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "settings.json"
        for profile, value in (("emulator", "production"), ("strict", "unknown"), ("strict", False), ("strict", None)):
            path.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "functions": {"taskRetryBackoff": value}}))
            errors = [subprocess.run([cli, "config", "show", "--config", path, "--json"], capture_output=True)
                      for cli in (rust, native)]
            assert all(r.returncode and not r.stdout for r in errors), (profile, value)
            assert errors[0].stderr == errors[1].stderr, (profile, value)
    for case in cases:
        short = case["Queue"] == "short"
        fixture = FIXTURE.replace("MINIMUM", "1" if short else "30").replace("MAXIMUM", "2" if short else "30")
        mode = case["Backoff"]
        with tempfile.TemporaryDirectory() as tmp:
            expected, actual = [sample(cli, ref, sdk, Path(tmp) / name, "strict", case, fixture, observe,
                                       exact=case["Profile"] == "exact", backoff=None if mode == "omitted" else mode)
                                for cli, ref, name in ((rust, True, "rust"), (native, False, "native"))]
            assert expected == actual, (case, expected, actual)
    print(f"{len(cases) * 18} virtual task retry schedules match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
