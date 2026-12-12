"""Compare Remote Config discovery, atomic publication and worker payloads with Rust."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_retry_idle import ROOT, SESSION, call, sample

PROJECT = "projects/demo-app"
SERVICE = "firebaseremoteconfig.googleapis.com"
FIRST = "google.firebase.remoteconfig.update"
SECOND = "google.firebase.remoteconfig.remoteConfig.v1.updated"
STAMP = "2026-02-01T08:00:00.123Z"


def fixture(generation):
    code = """
const record = value => require("node:fs").appendFileSync(state + "/events", JSON.stringify(value) + "\\n");
exports.visible = () => {};
exports.visible.__endpoint = {platform: "gcfv2", httpsTrigger: {}};
"""
    if generation in ("both", "first"):
        code += """
exports.first = (data, context) => record(["first", data, context]);
exports.first.__endpoint = {platform: "gcfv1", eventTrigger: {eventType: "google.firebase.remoteconfig.update", eventFilters: {resource: "projects/demo-app"}}};
"""
    if generation in ("both", "second"):
        code += """
exports.second = event => record(["second", event]);
exports.second.__endpoint = {platform: "gcfv2", eventTrigger: {eventType: "google.firebase.remoteconfig.remoteConfig.v1.updated", eventFilters: {}}};
"""
    if generation == "sdk":
        code += """
const v1 = require("firebase-functions/v1");
const {onConfigUpdated} = require("firebase-functions/v2/remoteConfig");
exports.first = v1.remoteConfig.onUpdate((data, context) => record(["first", data, context]));
exports.second = onConfigUpdated(event => record(["second", event]));
"""
    return code


def payload(i, row):
    data = {"versionNumber": i, "updateTime": STAMP}
    body = {"data": data}
    if row["Context"] in ("first", "both"):
        body["v1Context"] = {"eventType": FIRST, "eventId": str(i), "timestamp": STAMP,
                             "resource": {"name": PROJECT, "service": SERVICE}}
    if row["Context"] in ("second", "both"):
        body["v2Context"] = {"specversion": "1.0", "id": str(i), "source": f"//{SERVICE}/{PROJECT}",
                             "type": SECOND, "time": STAMP, "subject": PROJECT}
    if row["Data"] == "full" and "v2Context" in body:
        del body["v2Context"]["subject"]
    if row["Data"] == "full":
        data.update(description="設定", updateUser={"email": "owner@example.test"}, rollbackSource=0,
                    updateOrigin="REST_API", updateType="INCREMENTAL_UPDATE")
    elif row["Data"] in ("max", "overflow"):
        data["versionNumber"] = 2**53 - int(row["Data"] == "max")
    elif row["Data"] == "wrong":
        data["updateTime"] = "invalid"
    elif row["Data"] == "missing":
        del data["versionNumber"]
    return body


def observe(info, root, rows):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def request(path, method="GET", body=None):
        code, _, response = call(control, SESSION + path, info["controlToken"], method=method, payload=body)
        return code, response

    code, listing = request("/functions")
    assert code == 200
    results = [sorted(listing["functions"])]
    hub = "http://" + info["environment"]["FIREBASE_EMULATOR_HUB"] if root.name == "rust" else control + SESSION
    for i, row in enumerate(rows):
        toggle = "enable" if row["Enabled"] == "yes" else "disable"
        code, _, reply = call(hub, "/functions/" + toggle + "BackgroundTriggers", info["controlToken"], method="PUT")
        assert code == 200, reply
        result = request("/functions/remoteConfig:publish", "POST", payload(i, row))
        results.append(result)
    results.append(request("/functions/remoteConfig:publish", "POST"))
    code, idle = request(":awaitIdle", "POST", {"compact": True, "timeoutSeconds": 6})
    assert code == 200 and idle["idle"], idle
    events = root / "events"
    results.append(sorted([json.loads(line) for line in events.read_text().splitlines()], key=json.dumps) if events.exists() else [])
    assert sum(reply["deliveries"] for code, reply in results[1:-1] if code == 200) == len(results[-1])
    return results


def main(native, rust, sdk):
    with (ROOT / "verification/pict/functions-remote-publish.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for generation in ("both", "first", "second", "none", "sdk"):
        rows = sorted([row for row in cases if row["Generation"] == generation], key=lambda row: row["Enabled"])
        if generation == "sdk":
            rows = [{"Enabled": "yes", "Data": kind, "Context": "both"} for kind in ("full", "max")]
        with tempfile.TemporaryDirectory() as tmp:
            expected, actual = [sample(cli, ref, sdk, Path(tmp) / name, "emulator" if generation == "sdk" else "strict", rows, fixture(generation), observe)
                                for cli, ref, name in ((rust, True, "rust"), (native, False, "native"))]
            assert expected == actual, (generation, expected, actual)
    print(f"{len(cases)} Remote Config publications and two SDK cases match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
