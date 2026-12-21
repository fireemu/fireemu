"""Compare the exact 64 MiB Functions queue boundary for a single broker publish."""
import json
from pathlib import Path
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from functions_retry_idle import PROJECT, SESSION, call, sample


def fixture(extra):
    return r"""
const {appendFileSync} = require("node:fs");
const {onMessagePublished} = require("firebase-functions/v2/pubsub");
for (let i = 0; i < 128; ++i) {
    const name = "f" + String(i).padStart(3, "0") + (i === 127 ? "EXTRA" : "");
    exports[name] = onMessagePublished("room", event => appendFileSync(state + "/events", name + "\n"));
}
""".replace("EXTRA", "x" * extra)


def capacity(info, root, extra):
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

    assert publish("subscriptions/watch", {"topic": f"projects/{PROJECT}/topics/room"}, "PUT")[0] == 200

    stamp = "2026-02-01T08:00:00.000Z"
    kind = "google.cloud.pubsub.topic.v1.messagePublished"
    key = "0" * 17
    msg = {"data": "", "attributes": {"pad": ""}}
    event = dict(specversion="1.0", id=key, source=f"//pubsub.googleapis.com/projects/{PROJECT}/topics/room",
                 type=kind, time=stamp, data=dict(message=dict(msg, messageId=key, publishTime=stamp),
                                                subscription=f"projects/{PROJECT}/subscriptions/emulator-sub-room"))
    size = len(json.dumps(event, separators=(",", ":")).encode()) + len("f000" + kind + "topics/room")
    groups, rest = divmod(524288 - size, 4)
    msg["data"] = "YWFh" * groups
    msg["attributes"]["pad"] = "x" * rest
    status, reply = publish("topics/room:publish", {"messages": [msg]})
    assert status == (429 if extra else 200), (root.name, extra, status, str(reply)[:150])
    code, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                         payload={"compact": True, "timeoutSeconds": 25})
    assert code == 200 and idle["idle"], idle
    status, page = publish("subscriptions/watch:pull", {"maxMessages": 1, "returnImmediately": True})
    assert status == 200
    events = root / "events"
    if extra:
        assert not page.get("receivedMessages") and not events.exists()
        return reply
    assert [x["message"]["messageId"] for x in page["receivedMessages"]] == reply["messageIds"]
    assert sorted(events.read_text().splitlines()) == [f"f{i:03}" for i in range(128)]


def main(native, rust, sdk):
    for extra in (1, 0):
        with tempfile.TemporaryDirectory() as folder:
            results = [sample(cli, ref, sdk, Path(folder) / label, "emulator", extra, fixture(extra), capacity,
                              products="functions,pubsub") for cli, ref, label in ((rust, True, "rust"), (native, False, "native"))]
            assert results[0] == results[1], results
    print("Public fan-out matches at 64 MiB and one byte over")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
