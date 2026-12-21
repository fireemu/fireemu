"""Observe scheduled occurrences through a pull subscription and SDK callbacks."""
import csv
import json
from pathlib import Path
import sys
import tempfile
from urllib.request import Request, urlopen

from functions_retry_idle import PROJECT, ROOT, SESSION, call, sample

JOB = r"""
const {appendFileSync} = require("node:fs");
const v1 = require("firebase-functions/v1");
function record(name, context, message) {
    appendFileSync(state + "/events", JSON.stringify([name, context.eventId, context.timestamp,
        context.eventType, context.resource, message?.data, message?.attributes]) + "\n");
}
exports.tick = v1.pubsub.schedule("every 5 minutes").timeZone("UTC").onRun(context => record("job", context));
"""
PEER = r"""
exports.peer = v1.pubsub.topic("TOPIC").onPublish((message, context) => record("peer", context, message));
"""


def observe(info, root, row):
    host = info["environment"]["PUBSUB_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    topic = f"projects/{PROJECT}/topics/{row['topic']}"

    def broker(path, body, method):
        request = Request(f"http://{host}/v1/projects/{PROJECT}/subscriptions/watch{path}", method=method,
                          data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=10) as response:
            return json.load(response)

    def command(path, body):
        code, _, reply = call(control, SESSION + path, info["controlToken"], method="POST", payload=body)
        assert code == 200, (row, code, reply)
        return reply

    broker("", {"topic": topic}, "PUT")
    if row["Origin"] in ("deleted", "missingDue"):
        request = Request(f"http://{host}/v1/{topic}", method="DELETE")
        with urlopen(request, timeout=10) as response:
            assert response.status == 200
        if row["Origin"] == "deleted":
            code, _, reply = call(control, SESSION + "/functions/tick:run", info["controlToken"], method="POST", payload={})
            assert code == 400, (root.name, code, reply)
        else:
            command("/clock:advance", {"seconds": 300})
            code, reply = 200, None
        assert command(":awaitIdle", {"compact": True, "timeoutSeconds": 10})["idle"]
        assert not (root / "events").exists()
        _, _, state = call(control, SESSION + "/functions", info["controlToken"])
        assert state["deadLettered"] == 1 and state["pending"] == 0, (root.name, state)
        _, _, history = call(control, SESSION + "/functions/history", info["controlToken"])
        assert len(history["history"]) == 1 and history["deadLetters"] == history["history"], history
        request = Request(f"http://{host}/v1/{topic}", data=b"{}", method="PUT",
                          headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=10) as response:
            assert response.status == 200
        assert command("/functions/tick:run", {})["enqueued"]
        assert command(":awaitIdle", {"compact": True, "timeoutSeconds": 10})["idle"]
        assert len((root / "events").read_text().splitlines()) == 1
        return code, reply, history, state["causality"]["events"]
    if row["Origin"] == "manual":
        assert command("/functions/tick:run", {})["enqueued"]
    else:
        command("/clock:advance", {"seconds": 330})
    assert command(":awaitIdle", {"compact": True, "timeoutSeconds": 10})["idle"]
    if row["Origin"] == "repeat":
        assert command("/functions/tick:run", {})["enqueued"]
        assert command(":awaitIdle", {"compact": True, "timeoutSeconds": 10})["idle"]
        page = broker(":pull", {"maxMessages": 10, "returnImmediately": True}, "POST")
        ids = [x["message"]["messageId"] for x in page["receivedMessages"]]
        assert len(ids) == 2 and len(set(ids)) == 2, ids
        events = [json.loads(line) for line in (root / "events").read_text().splitlines()]
        for name in (["job", "peer"] if row["Peer"] == "subscribed" else ["job"]):
            assert [key for handler, key, *_ in events if handler == name] == ids
        return (int(ids[1]) - int(ids[0])) % 10**16
    page = broker(":pull", {"maxMessages": 10, "returnImmediately": True}, "POST")
    messages = [x["message"] for x in page.get("receivedMessages", [])]
    events = root / "events"
    lines = sorted(json.loads(line) for line in events.read_text().splitlines()) if events.exists() else []
    strict = row["Profile"] == "strict"
    names = ["job", "peer"] if strict and row["Peer"] == "subscribed" else ["job"]
    assert [event[0] for event in lines] == names, (root.name, row, lines)
    assert len(messages) == int(strict), (root.name, row, messages)
    if strict:
        key = messages[0]["messageId"]
        assert len(key) == 17 and key.startswith("2") and key.isdecimal(), key
        assert messages[0]["attributes"] == {"scheduled": "true"}
        assert all(event[1] == key for event in lines), (messages, lines)
        messages[0]["messageId"] = "<id>"
    for event in lines:
        assert event[1]
        event[1] = "<id>"
    return messages, lines


QUOTA = r"""
const {existsSync} = require("node:fs");
const {onMessagePublished} = require("firebase-functions/v2/pubsub");
const wake = new Int32Array(new SharedArrayBuffer(4));
async function hold() {
    while (!existsSync(state + "/release")) await Atomics.waitAsync(wake, 0, 0, 10).value;
}
for (let i = 0; i < 7; i++) exports["hold" + i] = onMessagePublished("fill", hold);
exports.extra = onMessagePublished("extra", hold);
for (let i = 0; i < 2; i++) exports["also" + i] = onMessagePublished("firebase-schedule-tick-us-central1", hold);
"""


def capacity(info, root, unused):
    host = info["environment"]["PUBSUB_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    token = info["controlToken"]

    def broker(path, body, method="POST"):
        req = Request(f"http://{host}/v1/projects/{PROJECT}/{path}", method=method,
                      data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urlopen(req, timeout=15) as response:
            return json.load(response)

    def fill(topic, count):
        result = broker("topics/" + topic + ":publish", {"messages": [{"data": "YQ=="}] * count})
        assert len(result["messageIds"]) == count

    broker("subscriptions/watch", {"topic": f"projects/{PROJECT}/topics/firebase-schedule-tick-us-central1"}, "PUT")
    fill("fill", 584)
    fill("extra", 6)
    results = []
    for count in (4094, 4096):
        code, _, body = call(control, SESSION + "/functions/tick:run", token, method="POST", payload={})
        results.append((count, code, body))
        page = broker("subscriptions/watch:pull", {"maxMessages": 1, "returnImmediately": True})
        assert not page.get("receivedMessages"), (root.name, count, page)
        if count == 4094:
            fill("extra", 2)
    return results


def main(native, rust, sdk):
    with tempfile.TemporaryDirectory() as folder:
        limits = [sample(cli, ref, sdk, Path(folder) / label, "strict", None, JOB + QUOTA, capacity,
                         products="functions,pubsub") for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
        assert [code for _, code, _ in limits[0]] == [400, 429], limits
        assert limits[0] == limits[1], limits
    with (ROOT / "verification/pict/functions-schedule-publish.tsv").open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    rows.extend(dict(Profile="strict", Origin=origin, Peer="none") for origin in ("repeat", "deleted", "missingDue"))
    rows.append(dict(Profile="strict", Origin="repeat", Peer="subscribed"))
    for row in rows:
        profile = row["Profile"]
        row["topic"] = "firebase-schedule-tick" + ("-us-central1" if profile == "strict" else "")
        source = JOB + (PEER.replace("TOPIC", row["topic"]) if row["Peer"] == "subscribed" else "")
        with tempfile.TemporaryDirectory() as folder:
            results = [sample(cli, ref, sdk, Path(folder) / label, profile, row, source, observe,
                              products="functions,pubsub") for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
            assert results[0] == results[1], (row, results)
    print(len(rows), "schedule publications match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
