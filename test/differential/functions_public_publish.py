"""Compare Pub/Sub REST and gRPC fan-out to SDK functions and ordinary pull subscriptions."""
import base64
import csv
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from firestore_grpc_kindless_list import fields, lf
from functions_retry_idle import PROJECT, ROOT, SESSION, call, sample

FIXTURE = r"""
const {appendFileSync} = require("node:fs");
const {onMessagePublished} = require("firebase-functions/v2/pubsub");
for (const [name, topic] of [["alpha", "single"], ["beta", "shared"], ["gamma", "shared"]]) {
    exports[name] = onMessagePublished(topic, event => {
        const m = event.data.message;
        appendFileSync(state + "/events", JSON.stringify([name, event.id, m.messageId, m.data, m.attributes,
            m.orderingKey, m.publishTime, event.time, event.source, event.data.subscription, event.type, event.subject, event.datacontenttype, event.specversion]) + "\n");
    });
}
"""


def grpc_publish(host, topic, messages, root):
    payload = lf(1, f"projects/{PROJECT}/topics/{topic}")
    for message in messages:
        item = lf(1, base64.b64decode(message["data"])) if "data" in message else b""
        for key, value in message["attributes"].items():
            item += lf(2, lf(1, key) + lf(2, value))
        if "orderingKey" in message:
            item += lf(5, message["orderingKey"])
        payload += lf(2, item)
    headers = root / "headers"
    reply = subprocess.run(["curl", "-q", "-sS", "--max-time", "10", "--http2-prior-knowledge", "--noproxy", "*",
                            "-H", "te: trailers", "-H", "content-type: application/grpc", "-D", str(headers),
                            "--data-binary", "@-", f"http://{host}/google.pubsub.v1.Publisher/Publish"],
                           input=struct.pack(">BI", 0, len(payload)) + payload, capture_output=True, check=True)
    assert "grpc-status: 0" in headers.read_text().lower(), headers.read_text()
    assert struct.unpack_from(">BI", reply.stdout) == (0, len(reply.stdout) - 5)
    return [value.decode() for n, value in fields(reply.stdout[5:]) if n == 1]


def observe(info, root, rows):
    host = info["environment"]["PUBSUB_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def public(path, body, method="POST"):
        request = Request(f"http://{host}/v1/projects/{PROJECT}/{path}", data=json.dumps(body).encode(),
                          method=method, headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=8) as response:
            return json.load(response)

    for topic in ("single", "shared"):
        public("subscriptions/control-" + topic, {"topic": f"projects/{PROJECT}/topics/{topic}"}, "PUT")
    expected = {}
    for index, row in enumerate(rows):
        topic = "shared" if row["Fanout"] == "two" else "single"
        messages = []
        for j in range(1 if row["Width"] == "single" else 3):
            item = {"attributes": {"label": "雪", "position": f"{index}/{j}"}}
            if row["Payload"] != "attributes":
                item["data"] = "AP8B" if row["Payload"] == "binary" else "YWJj"
            if row["Order"] == "named":
                item["orderingKey"] = "blue"
            messages.append(item)
        if row["transport"] == "grpc":
            ids = grpc_publish(host, topic, messages, root)
        else:
            ids = public(f"topics/{topic}:publish", {"messages": messages})["messageIds"]
        assert len(set(ids)) == len(messages)
        pulled = public(f"subscriptions/control-{topic}:pull", {"maxMessages": 10, "returnImmediately": True})
        assert sorted(entry["message"]["messageId"] for entry in pulled["receivedMessages"]) == sorted(ids)
        for j, key in enumerate(ids):
            for name in (("beta", "gamma") if topic == "shared" else ("alpha",)):
                expected[name, key] = (index, j)
    code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                         payload={"compact": True, "timeoutSeconds": 8})
    assert code == 200 and idle["idle"], idle
    events = root / "events"
    lines = events.read_text().splitlines() if events.exists() else []
    assert len(lines) == len(expected), (root.name, len(lines), len(expected))
    results = {}
    for line in lines:
        name, event_id, key, *rest = json.loads(line)
        assert event_id == key
        results[name, expected.pop((name, key))] = rest
    assert not expected
    return results


CAPACITY = r"""
const {appendFileSync} = require("node:fs");
const {onMessagePublished} = require("firebase-functions/v2/pubsub");
for (let i = 0; i < 5; ++i) {
    exports["handler" + i] = onMessagePublished("capacity", event => {
        appendFileSync(state + "/events", event.id + "\n");
    });
}
"""


def capacity(info, root, rows):
    host = info["environment"]["PUBSUB_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def publish(path, body, method="POST"):
        req = Request(f"http://{host}/v1/projects/{PROJECT}/{path}", data=json.dumps(body).encode(),
                      method=method, headers={"Content-Type": "application/json"})
        try:
            with urlopen(req, timeout=12) as reply:
                return reply.status, json.load(reply)
        except HTTPError as error:
            return error.code, json.load(error)

    assert publish("subscriptions/watch", {"topic": f"projects/{PROJECT}/topics/capacity"}, "PUT")[0] == 200
    msg = {"data": "YQ=="}
    denied = publish("topics/capacity:publish", {"messages": [msg] * 820})
    assert denied[0] == 429, (root.name, str(denied)[:200])
    pull = {"maxMessages": 10, "returnImmediately": True}
    status, page = publish("subscriptions/watch:pull", pull)
    assert status == 200 and not page.get("receivedMessages"), page
    status, reply = publish("topics/capacity:publish", {"messages": [msg]})
    assert status == 200, reply
    key, = reply["messageIds"]
    code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                         payload={"compact": True, "timeoutSeconds": 8})
    assert code == 200 and idle["idle"], idle
    status, page = publish("subscriptions/watch:pull", pull)
    assert status == 200 and [x["message"]["messageId"] for x in page["receivedMessages"]] == [key]
    assert (root / "events").read_text().splitlines() == [key] * 5
    return denied


DIRECT = r"""
const {appendFileSync} = require("node:fs");
const v1 = require("firebase-functions/v1");
exports.dailyJob = v1.pubsub.schedule("every 5 minutes").timeZone("UTC").onRun(context => {
    appendFileSync(state + "/events", JSON.stringify(["job", context.eventId, context.eventType, context.timestamp]) + "\n");
});
exports.regular = v1.pubsub.topic("firebase-schedule-dailyJob-us-central1").onPublish((message, context) => {
    appendFileSync(state + "/events", JSON.stringify(["sub", context.eventId, context.eventType, context.timestamp]) + "\n");
});
"""


def direct(info, root, profile):
    host = info["environment"]["PUBSUB_EMULATOR_HOST"]
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    topic = "firebase-schedule-dailyJob-us-central1"
    if profile == "emulator":
        topic = topic.removesuffix("-us-central1")
    messages = [{"data": "YQ=="}, {"attributes": {"scheduled": "true"}}]
    request = Request(f"http://{host}/v1/projects/{PROJECT}/topics/{topic}:publish",
                      data=json.dumps({"messages": messages}).encode(), headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=10) as response:
        ids = json.load(response)["messageIds"]
    code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                         payload={"compact": True, "timeoutSeconds": 8})
    assert code == 200 and idle["idle"], idle
    expected = ["job", "sub"] if profile == "strict" else ["sub"]
    rows = [json.loads(line) for line in (root / "events").read_text().splitlines()]
    assert sorted((name, key) for name, key, *_ in rows) == sorted((name, key) for name in expected for key in ids), (root.name, profile, rows)
    return sorted((name, ids.index(key), *rest) for name, key, *rest in rows)


def main(native, rust, sdk):
    with (ROOT / "verification/pict/functions-public-publish.tsv").open() as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory() as folder:
        refused = [sample(cli, ref, sdk, Path(folder) / label, "strict", [], CAPACITY, capacity, products="functions,pubsub")
                   for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
        assert refused[0] == refused[1], refused
    for profile in ("emulator", "strict"):
        with tempfile.TemporaryDirectory() as folder:
            runs = [sample(cli, ref, sdk, Path(folder) / label, profile, profile, DIRECT if profile == "strict" else DIRECT.replace("-us-central1", ""), direct,
                           products="functions,pubsub") for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
            assert runs[0] == runs[1], runs
        rows = [dict(r, transport=wire) for wire in ("rest", "grpc") for r in table if r["Profile"] == profile]
        with tempfile.TemporaryDirectory() as folder:
            expected, actual = (sample(cli, ref, sdk, Path(folder) / label, profile, rows, FIXTURE, observe,
                                       products="functions,pubsub") for cli, ref, label in
                                ((rust, True, "rust"), (native, False, "native")))
        for key in expected:
            assert expected[key] == actual[key], (key, expected[key], actual[key])
        print(profile, len(expected), "public Pub/Sub deliveries match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
