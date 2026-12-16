"""Compare schedule callback and causality timestamps with the public Rust control API."""

import csv
from datetime import datetime, timedelta
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile

from functions_outbox_records import PROJECT, ROOT, SESSION, wait_for
from resources_session_scope import call


TABLE = ROOT / "verification/pict/functions-schedule-precision.tsv"
FRACTIONS = {"whole": "", "millis": ".123000000", "micros": ".123456000",
             "first": ".000000001", "nanos": ".123456789", "last": ".999999999"}
FIXTURE = """
const {onSchedule} = require("firebase-functions/v2/scheduler");
exports.failure = onSchedule({schedule: "* * * * *", timeZone: "UTC"}, event => {
    console.log("scheduled", event.scheduleTime);
    throw new Error("fixture-terminal");
});
"""


def timeline(rows):
    # Start with the regression clock, then advance within a minute for manual runs.
    manual = [FRACTIONS[r["Fraction"]] for r in rows if r["Trigger"] == "manual"]
    manual.remove(FRACTIONS["nanos"])
    rng = random.Random(793)
    manual.extend(f".{rng.randrange(1, 10**9):09d}" for _ in range(4))
    for second, fraction in enumerate([FRACTIONS["nanos"], *manual]):
        instant = f"2026-02-01T08:00:{second:02d}{fraction}Z"
        yield "manual", instant, instant
    # Each automatic run must retain its own minute boundary even on a late advance.
    scheduled = [FRACTIONS[r["Fraction"]] for r in rows if r["Trigger"] == "scheduler"]
    for minute, fraction in enumerate(scheduled, 1):
        prefix = f"2026-02-01T08:{minute:02d}:00"
        yield "scheduler", prefix + fraction + "Z", prefix + "Z"
    before_epoch = "1969-12-31T23:59:59.999999999Z"
    yield "manual", before_epoch, before_epoch


def exercise(info, cases):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def request(route, payload=None):
        status, _, body = call(control, SESSION + route, info["controlToken"],
                               method="GET" if payload is None else "POST", payload=payload)
        assert status == 200, (route, status, body)
        return body

    for index, (source, now, _) in enumerate(cases):
        if index and now < cases[index - 1][1]:
            request("/clock:set", {"instant": now, "allowBackwards": True})
        elif index:
            request("/clock:advanceTo", {"instant": now})
        if source == "manual":
            assert request("/functions/failure:run", {})["enqueued"]
        assert request(":awaitIdle", {"scope": "runnable", "timeoutSeconds": 5})["idle"]

    lines = request("/functions/logs")["lines"]
    callbacks = [line.split()[-1] for line in lines if " scheduled " in line and line.startswith("info ")]
    events = request("/functions")["causality"]["events"]
    assert len(events) == len(callbacks) == len(cases), (len(events), callbacks)
    observed = []
    for event, stamp in zip(events, callbacks):
        first = event["phases"][0]
        assert event["terminal"] and first["phase"] == "registered", event
        observed.append((event["source"], stamp, first["at"]))
    return observed


def sample(binary, reference, sdk, profile, cases):
    with tempfile.TemporaryDirectory(prefix="femu-schedule-precision-") as directory:
        root = Path(directory)
        (root / "node_modules").symlink_to(sdk, target_is_directory=True)
        (root / "package.json").write_text('{"name":"schedule-precision","main":"index.cjs"}')
        (root / "index.cjs").write_text(FIXTURE)
        config, ready = root / "settings.json", root / "ready"
        config.write_text(json.dumps({
            "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
            "daemon": {"clock": "frozen", "clockStart": cases[0][1]},
            "functions": {"source": "."},
        }))
        args = [binary, "up", "--only", "functions", "--project", PROJECT, "--config", config,
                "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
                "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto"]
        if reference:
            args.extend(["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"])
        else:
            args.extend(["--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"])
        with (root / "daemon.log").open("w") as log:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                wait_for(lambda: ready.is_file() or child.poll() is not None, str(binary))
                if not ready.is_file():
                    raise AssertionError((root / 'daemon.log').read_text())
                return exercise(json.loads(ready.read_text()), cases)
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("strict", "emulator"):
        cases = list(timeline([row for row in rows if row["Profile"] == profile]))
        expected = sample(reference, True, sdk, profile, cases)
        actual = sample(native, False, sdk, profile, cases)
        for case, want, got in zip(cases, expected, actual):
            source, now, stamp = case
            # Both fixture dates are winter dates in Los Angeles. Keep all nine digits outside datetime.
            callback = stamp
            if profile == "strict":
                local = datetime.fromisoformat(stamp[:19]) - timedelta(hours=8)
                callback = local.isoformat() + stamp[19:-1].rstrip("0") + "-08:00"
            assert want == (source, callback, stamp), (profile, now, want)
            assert got == want, (profile, now, want, got)
        print(profile, len(cases), "schedule timestamps matched")


if __name__ == "__main__":
    main()
