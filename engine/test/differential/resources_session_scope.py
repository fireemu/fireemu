"""Compare the public scope and retention projection of resource diagnostics."""

import csv
import json
from collections import defaultdict
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

PROJECT = "demo-resources"
NAMED_PROJECT = "demo-resources-named"
SESSIONS = "/v1/sessions"
SESSION_NAME = {"default": "default", "named": "held", "unknown": "missing",
                "encoded": "%68eld", "deleted": "held", "recreated": "held",
                "longUnknown": "a" * 129}
EXPECTED_ROOTS = {"default": ["a-default", "z-default"], "named": ["only-named"], "recreated": []}


def call(base, path, token, *, method="GET", payload=None, browser=False):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if browser:
        headers["Origin"] = "http://localhost:5173"
    body = json.dumps(payload).encode() if payload is not None else None
    try:
        with urlopen(Request(base + path, body, headers, method=method), timeout=10) as response:
            return response.status, response.headers.get("Cache-Control"), json.load(response)
    except HTTPError as response:
        return response.code, response.headers.get("Cache-Control"), json.load(response)


def sample(binary, reference, modules, enabled, rows):
    with tempfile.TemporaryDirectory(prefix="femu-resources-scope-") as tmp:
        root = Path(tmp)
        ready, config = root / "ready", root / "settings.json"
        content = {"schemaVersion": 1, "profile": "emulator",
                   "daemon": {"clockStart": "2026-02-01T08:00:00Z"}, "appCheck": {"enabled": False}}
        services = "firestore"
        if enabled:
            content["functions"] = {"source": "."}
            (root / "node_modules").symlink_to(modules, target_is_directory=True)
            (root / "package.json").write_text('{"name":"resources-fixture","main":"index.cjs"}')
            (root / "index.cjs").write_text(
                'const {onRequest}=require("firebase-functions/v2/https");'
                'exports.fixture=onRequest((req,res)=>res.send("ok"));'
            )
            services += ",functions"
        config.write_text(json.dumps(content))
        args = [binary, "up", "--only", services, "--project", PROJECT, "--http-port", "0",
                "--firestore-port", "0", "--ready-file", ready, "--owner-stdin", "--config", config]
        if enabled:
            args.extend(["--functions-port", "0", "--tasks-port", "0"])
        if reference:
            args.extend(["--auth-port", "0", "--ui-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"])
        elif enabled:
            args.extend(["--runner-script", Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs"])
        with (root / "daemon.log").open("w+") as log:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 30
                while not ready.is_file():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise AssertionError((binary, (root / 'daemon.log').read_text()))
                    time.sleep(.02)
                startup = json.loads(ready.read_text())
                control = "http://" + urlsplit(startup["controlUrl"]).netloc
                token = startup["controlToken"]

                def mutate(path, method="POST", payload=None):
                    result = call(control, path, token, method=method, payload=payload)
                    assert result[0] == 200, result

                mutate(SESSIONS, payload={"name": "held", "project": NAMED_PROJECT})
                for name in ("z-default", "a-default", "z-default"):
                    mutate(SESSIONS + "/default/snapshots", payload={"name": name})
                firestore = "http://" + startup["environment"]["FIRESTORE_EMULATOR_HOST"]
                doc = f"/v1/projects/{NAMED_PROJECT}/databases/(default)/documents/items/retained"
                write = call(firestore, doc, "owner", method="PATCH",
                             payload={"fields": {"description": {"stringValue": "scoped snapshot contents"}}})
                assert write[0] == 200, write
                mutate(SESSIONS + "/held/snapshots", payload={"name": "only-named"})
                results = {}
                for stage in ("initial", "deleted", "recreated"):
                    if stage == "deleted":
                        mutate(SESSIONS + "/held", method="DELETE")
                    elif stage == "recreated":
                        mutate(SESSIONS, payload={"name": "held", "project": NAMED_PROJECT})
                    for row in rows:
                        session, caller = row["Session"], row["Caller"]
                        if stage != (session if session in {"deleted", "recreated"} else "initial"):
                            continue
                        browser = caller == "browserWithoutToken"
                        path = f"{SESSIONS}/{SESSION_NAME[session]}/resources?fixture=1"
                        results[session, caller] = call(control, path, None if browser else token, browser=browser)
                return results
            finally:
                child.stdin.close()
                try:
                    child.wait(8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(5)


def project_resources(result, enabled, session, caller, reference):
    status, cache, document = result
    assert cache == "no-store", result
    if caller == "browserWithoutToken":
        assert status == 403, result
        return status, cache, document
    if session in {"unknown", "encoded", "deleted", "longUnknown"}:
        assert status == 404, result
        return status, cache, document
    assert status == 200 and document["complete"] is True, result
    assert document["project"] == (PROJECT if session == "default" else NAMED_PROJECT), result
    assert document["session"] == SESSION_NAME[session] and document["schemaVersion"] == 1, result
    assert document["rootBudget"] == 64, result
    services = {svc["service"]: svc for svc in document["services"]}
    assert ("functions" in services) == enabled, services
    if enabled and session == "default":
        gauges = [g for g in services["functions"]["gauges"] if g["id"] == "invocations.running"]
        assert gauges == [{"id": "invocations.running", "measure": "logical", "unit": "count",
                           "current": 0, "limit": 8, "reclaimable": 0}], gauges
    if enabled and session == "default" and not reference:
        assert any(row["reason"] == "schedule.overlap" for row in services["functions"]["refusals"])
    if enabled and session != "default":
        assert services["functions"] == {"service": "functions", "gauges": [], "refusals": [],
                                         "roots": {"total": 0, "truncated": False, "items": []}}
    snapshots = services["snapshots"]
    retained = next(gauge for gauge in snapshots["gauges"] if gauge["id"] == "snapshots.retained")
    roots = snapshots["roots"]
    assert roots["total"] == retained["current"] == len(roots["items"]), snapshots
    assert not roots["truncated"] and not snapshots["refusals"], snapshots
    assert [root["id"] for root in roots["items"]] == EXPECTED_ROOTS[session], snapshots
    assert all(root["kind"] == "snapshot" and root["outstanding"] is False for root in roots["items"])
    if reference or session != "default" or not roots["items"]:
        size = next(gauge for gauge in snapshots["gauges"] if gauge["id"] == "snapshots.retained_bytes")
        assert size["measure"] == "estimate" and size["unit"] == "bytes"
        assert size["current"] == sum(root["bytes"] for root in roots["items"]), snapshots
        if session == "named":
            assert size["current"] > 0, snapshots
    return status, cache, document["session"], document["project"], retained, [
        (root["kind"], root["id"], root["outstanding"]) for root in roots["items"]
    ]


def main():
    native, reference, modules = (Path(arg).resolve() for arg in sys.argv[1:])
    table = Path(__file__).resolve().parents[2] / "verification/pict/resources-session-scope.tsv"
    cases = defaultdict(list)
    with table.open(newline="") as fixture:
        for row in csv.DictReader(fixture, delimiter="\t"):
            cases[row["Functions"] == "enabled"].append(row)
    failures = []
    for enabled, rows in cases.items():
        rust = sample(reference, True, modules, enabled, rows)
        c = sample(native, False, modules, enabled, rows)
        for key, expected in rust.items():
            actual = c[key]
            print(json.dumps({"functions": enabled, "case": key, "rust": expected, "c": actual}), flush=True)
            try:
                assert project_resources(actual, enabled, *key, False) == project_resources(expected, enabled, *key, True)
            except (AssertionError, KeyError, StopIteration) as error:
                failures.append((enabled, key, str(error)))
    assert not failures, failures


if __name__ == "__main__":
    main()
