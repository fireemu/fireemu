"""Compare control publish responses and the bytes received by a second-generation function."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_retry_idle import ROOT, SESSION, call, sample

FIXTURE = """
const {appendFileSync} = require("node:fs");
const {onMessagePublished} = require("firebase-functions/v2/pubsub");
exports.observe = onMessagePublished("demo-topic", event => {
    const message = event.data.message;
    appendFileSync(state + "/events", JSON.stringify([message.attributes.row, message.data, message.messageId]) + "\\n");
});
"""


def observe(info, root, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    messages = []
    for i, row in enumerate(rows):
        message = {"attributes": {"row": str(i)}}
        if row["Json"] != "missing":
            message["json"] = {"object": {"z": 2, "a": "東京"}, "array": [1, None, False, {}],
                               "null": None, "number": 1.0, "text": 'a"b\n', "boolean": False}[row["Json"]]
        if row["Data"] != "absent":
            message["data"] = {"null": None, "empty": "", "string": "YWJj"}[row["Data"]]
        messages.append(message)
    code, _, response = call(control, SESSION + "/pubsub/topics/demo-topic:publish", info["controlToken"],
                             method="POST", payload={"messages": messages})
    assert code == 200 and len(response["messageIds"]) == len(rows), response
    code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                        payload={"compact": True, "timeoutSeconds": 6})
    assert code == 200 and idle["idle"], idle
    events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    assert sorted(int(i) for i, _, _ in events) == list(range(len(rows))), events
    ids = response["messageIds"]
    assert len(set(ids)) == len(ids) and all(key.isdecimal() for key in ids)
    assert all(ids[int(i)] == message_id for i, _, message_id in events)
    return {i: data for i, data, _ in events}


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with (ROOT / "verification/pict/functions-json-publish.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    errors = []
    for profile in ("emulator", "strict"):
        rows = [row for row in table if row["Profile"] == profile]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            expected = sample(reference, True, sdk, root / "rust", profile, rows, FIXTURE, observe)
            actual = sample(native, False, sdk, root / "native", profile, rows, FIXTURE, observe)
        errors += [(rows[int(i)], data, actual[i]) for i, data in expected.items() if data != actual[i]]
    assert not errors, errors
    print(f"{len(table)} published message payloads match with consistent response IDs")


if __name__ == "__main__":
    main()
