"""Compare worker startup timestamps and timer drains with one uninvoked export."""

import json
from pathlib import Path
import sys
import tempfile
from urllib.request import urlopen

from functions_retry_idle import PROJECT, SESSION, call, sample


FIXTURE = """
const {onRequest} = require("firebase-functions/v2/https");
const loaded = Date.now();
const fired = [];
function handler(name) {
    return onRequest((req, res) => {
        if (req.query.arm) {
            setTimeout(() => fired.push([1, Date.now()]), 1000);
            setTimeout(() => fired.push([2, Date.now()]), 1000);
        }
        res.json({name, loaded, now: Date.now(), fired});
    });
}
exports.alpha = handler("alpha");
exports.beta = handler("beta");
exports.cold = handler("cold");
"""


def observe(info, _root, _rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    functions = info["environment"]["FIREEMU_FUNCTIONS_HOST"]
    trace = {}

    def command(label, action="runDue", payload=None):
        status, _, body = call(control, SESSION + "/clock:" + action, info["controlToken"], method="POST",
                               payload={"budget": 1} if payload is None else payload)
        trace[label] = (status, body)

    def invoke(label, arm=False):
        for name in ("beta", "alpha"):
            suffix = "?arm=1" if arm else ""
            with urlopen(f"http://{functions}/{PROJECT}/us-central1/{name}{suffix}", timeout=5) as response:
                trace[label + " " + name] = json.load(response)

    command("freeze", "freeze", {})
    command("before startup", "advance", {"seconds": 7})
    command("cold")
    invoke("arm", arm=True)
    command("pending")
    command("deadline", "advance", {"seconds": 1})
    for step in ("first", "second", "empty"):
        command(step)
        invoke(step)
    return trace


def run(binary, reference, sdk, root):
    return sample(binary, reference, sdk, root, "strict", None, FIXTURE, observe,
                  clock={"date": "virtual", "timers": "virtual"}, isolation="function")


def check_reference(trace):
    # The frozen daemon starts at 2026-02-01T08:00:00Z. Workers load seven seconds later.
    loaded, deadline = 1769932807000, 1769932808000
    for step, executed, pending, due in (("cold", 0, 0, 0), ("pending", 0, 2, 0), ("first", 1, 1, 1),
                                         ("second", 1, 0, 0), ("empty", 0, 0, 0)):
        status, body = trace[step]
        assert status == 200, (step, body)
        entries = body["codebases"]
        assert [entry["function"] for entry in entries] == ["alpha", "beta", "cold"], entries
        for entry in entries:
            timers = entry["timers"]
            if step == "cold" or entry["function"] == "cold":
                assert timers is None, (step, entry)
            else:
                assert (timers["executed"], timers["pending"], timers["due"]) == (executed, pending, due), (step, entry)
    for name in ("alpha", "beta"):
        for step, count in (("arm", 0), ("first", 1), ("second", 2), ("empty", 2)):
            observation = trace[step + " " + name]
            assert observation == {"name": name, "loaded": loaded, "now": deadline if count else loaded,
                                   "fired": [[i + 1, deadline] for i in range(count)]}, observation


def compare_timers(native, reference, sdk):
    with tempfile.TemporaryDirectory(prefix="femu-isolated-timers-") as folder:
        root = Path(folder)
        expected = run(reference, True, sdk, root / "rust")
        check_reference(expected)
        actual = run(native, False, sdk, root / "native")
    differences = [step for step in expected if expected[step] != actual[step]]
    assert not differences, (differences, expected[differences[0]], actual[differences[0]])
    print("Isolated worker startup clocks and per-function timer budgets match")


if __name__ == "__main__":
    compare_timers(*(Path(arg).resolve() for arg in sys.argv[1:]))
