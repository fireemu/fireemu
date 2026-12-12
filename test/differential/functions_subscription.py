"""Compare Pub/Sub subscription names as delivered to second-generation SDK handlers."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_retry_idle import ROOT, SESSION, call, sample

TOPICS = {"sample": "demo-topic", "boundary": "T" * 127}
REGIONS = {"observe": "us-central1", "mixedCase": "europe-west1"}


def fixture(rows):
    script = """
const {appendFileSync} = require("node:fs");
const {onMessagePublished} = require("firebase-functions/v2/pubsub");
function register(name, options) {
    exports[name] = onMessagePublished(options, event => {
        appendFileSync(state + "/events", JSON.stringify([name, event.data.subscription]) + "\\n");
    });
}
"""
    for row in rows:
        options = {"topic": TOPICS[row["Topic"]], "region": REGIONS[row["Function"]]}
        script += f'register("{name(row)}", {json.dumps(options)});\n'
    return script


def name(row):
    return row["Function"] + row["Topic"]


def observe(info, root, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = info["controlToken"]
    for topic in sorted({TOPICS[row["Topic"]] for row in rows}):
        code, _, reply = call(control, SESSION + "/pubsub/topics/" + topic + ":publish", token,
                              method="POST", payload={"messages": [{"data": "YQ=="}]})
        assert code == 200 and len(reply["messageIds"]) == 1, reply
    code, _, idle = call(control, SESSION + ":awaitIdle", token, method="POST",
                         payload={"compact": True, "timeoutSeconds": 6})
    assert code == 200 and idle["idle"], idle
    events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    assert sorted(event[0] for event in events) == sorted(map(name, rows)), events
    return dict(events)


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with (ROOT / "verification/pict/functions-subscription.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for profile in ("strict", "emulator"):
        rows = [row for row in table if row["Profile"] == profile]
        script = fixture(rows)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected = sample(reference, True, sdk, root / "rust", profile, rows, script, observe)
            actual = sample(native, False, sdk, root / "native", profile, rows, script, observe)
        differences.extend((profile, key, sub, actual[key]) for key, sub in expected.items() if sub != actual[key])
    assert not differences, differences
    print(f"{len(table)} Pub/Sub event subscription names match")


if __name__ == "__main__":
    main()
