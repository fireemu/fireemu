"""Compare Remote Config discovery, atomic publication and worker payloads with Rust."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_retry_idle import ROOT, SESSION, call, sample, wait_for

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
    status, _, denial = call(control, SESSION + "/functions/remoteConfig:publish", None, method="POST", payload={})
    results = [sorted(listing["functions"]), (status, denial)]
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
    assert sum(reply["deliveries"] for code, reply in results[2:-1] if code == 200) == len(results[-1])
    return results


def capacity(info, root, one_extra):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")
    outcomes = []
    for excess in ((0,) if one_extra else (1, 0, 0)):
        body = payload(1, {"Data": "minimal", "Context": "second"})
        body["data"]["description"] = ""
        envelope = dict(body["v2Context"], data=body["data"])
        length = len(json.dumps(envelope, separators=(",", ":")).encode())
        overhead = len("probe000") + len(SECOND) + len(PROJECT)
        body["data"]["description"] = "x" * (262144 - length - overhead + excess)
        code, _, reply = call(control, SESSION + "/functions/remoteConfig:publish", info["controlToken"],
                              method="POST", payload=body)
        outcomes.append((code, reply))
        if code == 200:
            status, _, idle = call(control, SESSION + ":awaitIdle", info["controlToken"], method="POST",
                                   payload={"compact": True, "timeoutSeconds": 20})
            assert status == 200 and idle["idle"], idle
    return outcomes


def retry(info, root, unused):
    control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

    def request(path, body):
        code, _, response = call(control, SESSION + path, info["controlToken"], method="POST", payload=body)
        assert code == 200, response
        return response

    assert request("/functions/remoteConfig:publish", payload(1, {"Data": "minimal", "Context": "both"})) == {"deliveries": 2}
    def settled():
        _, _, state = call(control, SESSION + "/functions", info["controlToken"])
        return state["retryWaiting"] + state["deadLettered"] == 2

    wait_for(settled, "initial Remote Config attempts")
    request("/clock:advance", {"seconds": 20})
    assert request(":awaitIdle", {"scope": "runnable", "timeoutSeconds": 6})["idle"]
    status, _, state = call(control, SESSION + "/functions", info["controlToken"])
    assert status == 200
    events = sorted((e["function"], e["source"], e["eventType"], e["terminal"]) for e in state["causality"]["events"])
    return sorted((root / "attempts").read_text().splitlines()), events


def boundaries(native, rust, sdk):
    attempts = """
const {appendFileSync} = require("node:fs");
const tried = new Set();
for (const name of ["first", "second"]) {
  const endpoint = exports[name].__endpoint;
  endpoint.eventTrigger.retry = true;
  exports[name] = () => {
    appendFileSync(state + "/attempts", name + "\\n");
    if (!tried.has(name)) {tried.add(name); throw new Error("first attempt");}
  };
  exports[name].__endpoint = endpoint;
}
"""
    targets = """
for (let i = 0; i < 256; i++) {
  const fn = () => {};
  fn.__endpoint = exports.second.__endpoint;
  exports["probe" + String(i).padStart(3, "0")] = fn;
}
delete exports.second;
delete exports.visible;
"""
    extended = targets + "exports.probe255X = exports.probe255; delete exports.probe255;\n"
    for check, code, extra in [(retry, fixture("both") + attempts, False),
                               (capacity, fixture("second") + targets, False),
                               (capacity, fixture("second") + extended, True)]:
        with tempfile.TemporaryDirectory() as tmp:
            expected, actual = [sample(cli, ref, sdk, Path(tmp) / name, "strict", extra, code, check)
                                for cli, ref, name in ((rust, True, "rust"), (native, False, "native"))]
            if check == capacity:
                assert [status for status, _ in expected] == ([429] if extra else [429, 200, 200])
            assert expected == actual, (check.__name__, expected, actual)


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
    boundaries(native, rust, sdk)
    print(f"{len(cases)} Remote Config publications and two SDK cases match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
