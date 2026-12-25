"""Compare deferred Auth lifecycle deliveries against the Rust runtime."""

import csv
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def request(url, body=None, token=None):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        with urlopen(Request(url, data=None if body is None else json.dumps(body).encode(), headers=headers),
                     timeout=90) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


def await_value(check, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError("condition did not become true")


def sample(binary, reference, root, modules, profile, action):
    root.mkdir()
    source = root / "codebase"
    state = (root / "state").resolve()
    source.mkdir()
    state.mkdir()
    (source / "node_modules").symlink_to(modules, target_is_directory=True)
    (source / "package.json").write_text('{"name":"auth-backlog","main":"index.cjs"}')
    (root / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "scheduler": {"catchUp": "all", "maxCatchUpRuns": 4096, "overlap": "allow"},
        "functions": {"source": "codebase", "maxGlobalConcurrency": 1, **({} if reference else {"maxOutboxRecords": 4096})},
    }))
    # Control files stay outside the watched codebase and remain shared across runner generations.
    (source / "index.cjs").write_text("const state = " + json.dumps(str(state)) + ";\n" + """
const fs = require("node:fs");
const path = require("node:path");
const marker = (name) => path.join(state, name);
const { onSchedule } = require("firebase-functions/v2/scheduler");
const { auth } = require("firebase-functions/v1");
if (fs.existsSync(marker("crashed"))) {
    fs.writeFileSync(marker("replacement"), "");
    const wait = new Int32Array(new SharedArrayBuffer(4));
    while (!fs.existsSync(marker("resume"))) Atomics.wait(wait, 0, 0, 25);
}
exports.fill = onSchedule({schedule: "* * * * *", timeZone: "UTC"}, async () => {
    if (!fs.existsSync(marker("filler-started"))) fs.writeFileSync(marker("filler-started"), "");
    while (!fs.existsSync(marker("release"))) {
        if (fs.existsSync(marker("crash")) && !fs.existsSync(marker("crashed"))) {
            fs.writeFileSync(marker("crashed"), String(process.pid));
            process.exit(21);
        }
        await new Promise(setImmediate);
    }
});
exports.first = auth.user().onCreate(user => fs.appendFileSync(marker("delivered"), "first:" + user.uid + "\\n"));
exports.second = auth.user().onCreate(user => fs.appendFileSync(marker("delivered"), "second:" + user.uid + "\\n"));
exports.deleteFirst = auth.user().onDelete(user => fs.appendFileSync(marker("delivered"), "deleteFirst:" + user.uid + "\\n"));
exports.deleteSecond = auth.user().onDelete(user => fs.appendFileSync(marker("delivered"), "deleteSecond:" + user.uid + "\\n"));
""")
    ready = root / "ready.json"
    cmd = [str(binary), "up", "--config", "settings.json", "--only", "auth,functions", "--project", "demo-app",
           "--http-port", "0", "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto",
           "--owner-stdin", "--ready-file", str(ready)]
    if reference:
        cmd += ["--auth-port", "0", "--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"]
    else:
        cmd += ["--runner-script", str(Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs")]
    log = root / "daemon.log"
    with log.open("wb") as output:
        child = subprocess.Popen(cmd, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
        try:
            await_value(lambda: ready.is_file() or child.poll() is not None)
            if not ready.is_file():
                raise AssertionError(log.read_text())
            desc = json.loads(ready.read_text())
            token = desc["controlToken"]
            control = desc["controlUrl"].split("/v1")[0].rstrip("/") + "/v1/sessions/default"
            base = desc.get("uiUrl")
            if not base:
                base = await_value(lambda: re.search(r"Emulator UI: (http://127\.0\.0\.1:[0-9]+)", log.read_text()))[1]
            ui = base.rstrip("/").removesuffix("/ui") + "/ui/api/functions"
            auth = "http://" + desc["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
            auth += "/identitytoolkit.googleapis.com/v1/accounts"
            def status():
                code, doc = request(ui, token=token)
                assert code == 200, doc
                return doc["status"]
            def post(path, body):
                code, doc = request(control + path, body, token)
                assert 200 <= code < 300, (path, code, doc)
                return doc
            def refusals():
                try:
                    with urlopen(Request(control + "/resources", headers={"Authorization": "Bearer " + token}),
                                 timeout=10) as response:
                        assert response.status == 200
                        assert response.headers["Cache-Control"] == "no-store"
                        report = json.load(response)
                except HTTPError as error:
                    return {"status": error.code}
                assert report["complete"] == reference, report
                if not reference:
                    assert report["errors"][0]["service"] == "resources", report
                services = [s for s in report["services"] if s["service"] == "functions"]
                assert len(services) == 1, report
                assert report["schemaVersion"] == 1 and report["session"] == "default"
                assert report["project"] == "demo-app" and report["rootBudget"] == 64
                return {refusal["reason"]: refusal["count"] for refusal in services[0]["refusals"]
                        if refusal["reason"].startswith("admission.auth_event_")}
            initial = status().get("authEventsPending")
            post("/clock:advance", {"seconds": 4096 * 60})
            def filler_is_running():
                current = status()
                return ((state / "filler-started").is_file() and current["running"] == 1
                        and current["pending"] + current["running"] == 4096)

            await_value(filler_is_running)
            if action == "overflow":
                initial_refusals = refusals()
                try:
                    urlopen(Request(control + "/resources", headers={"Origin": "http://localhost:5173"}), timeout=10)
                except HTTPError as error:
                    assert error.code == 403, error
                else:
                    raise AssertionError("browser resource request accepted without a control token")
                admin = auth.removesuffix("/v1/accounts") + "/v1/projects/demo-app/accounts"
                for ordinal in range(4097):
                    code, result = request(admin, {"localId": "user-" + str(ordinal)}, token="owner")
                    assert code == 200, (ordinal, code, result)
                held = status()["authEventsPending"]
                saturated = refusals()
                warning = log.read_text().count("an Auth user event was dropped: the event queue is full and the held backlog is at its bound")
                post("/reset", {"waitForFunctions": True})
                return {"initial": initial, "before": initial_refusals, "held": held,
                        "saturated": saturated, "warning": warning, "after": refusals()}
            users = []
            codes = []
            tokens = []
            for no in range(2):
                code, user = request(auth + ":signUp?key=fake-api-key", {"email": f"fixture{no}@example.test", "password": "password123"})
                codes.append(code)
                if code == 200:
                    users.append(user["localId"])
                    tokens.append(user["idToken"])
            if tokens:
                code, _ = request(auth + ":delete?key=fake-api-key", {"idToken": tokens[0]})
                codes.append(code)
            waiting = status().get("authEventsPending")
            down = None
            if action == "crash":
                (state / "crash").touch()
                await_value(lambda: (state / "replacement").is_file())
                down = status()
                assert not down["runnerAlive"], down
                (state / "resume").touch()
            if action == "reset":
                post("/reset", {"waitForFunctions": True})
            else:
                (state / "release").touch()
                assert post(":awaitIdle", {"timeoutMs": 60000})["idle"]
            end = status().get("authEventsPending")
            delivered = (state / "delivered").read_text().splitlines() if (state / "delivered").exists() else []
            # Normalize backend-specific account IDs by their creation order.
            mapped = [[name, users.index(uid)] for name, uid in (line.split(":") for line in delivered)]
            result = {"initial": initial, "held": {"count": waiting, "codes": codes},
                      "cleared": {"count": end, "deliveries": mapped}}
            if down is not None:
                result["duringCrash"] = down["authEventsPending"]
                result["recovered"] = status()["runnerAlive"]
            return result
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=5)


def main():
    native, rust, modules = (Path(arg).resolve() for arg in sys.argv[1:4])
    if len(sys.argv) > 4:
        action = sys.argv[4]
        assert action in {"overflow", "crash"}
        for profile in ("strict", "emulator"):
            with tempfile.TemporaryDirectory(prefix="femu-auth-diagnostics-") as directory:
                root = Path(directory)
                expected = sample(rust, True, root / "rust", modules, profile, action)
                print("reference", profile, expected, flush=True)
                if action == "overflow":
                    assert expected == {"initial": 0, "before": {}, "held": 4096,
                        "saturated": {"admission.auth_event_deferred": 4096, "admission.auth_event_dropped": 1},
                        "warning": 1, "after": {}}, expected
                else:
                    assert expected["duringCrash"] == 3 and expected["recovered"], expected
                    assert expected["cleared"] == {"count": 0, "deliveries":
                        [["first", 0], ["second", 0], ["first", 1], ["second", 1], ["deleteFirst", 0], ["deleteSecond", 0]]}
                actual = sample(native, False, root / "c", modules, profile, action)
                assert actual == expected, (profile, action, expected, actual)
                print(profile, action, json.dumps(actual), flush=True)
        return
    matrix = Path(__file__).resolve().parents[2] / "verification/pict/functions-auth-pending.tsv"
    with matrix.open(newline="") as fixture:
        rows = list(csv.DictReader(fixture, delimiter="\t"))
    for profile, action in dict.fromkeys((row["Profile"], row["Action"]) for row in rows):
        with tempfile.TemporaryDirectory(prefix="femu-auth-backlog-") as directory:
            root = Path(directory)
            expected = sample(rust, True, root / "rust", modules, profile, action)
            assert expected == {
                "initial": 0, "held": {"count": 3, "codes": [200, 200, 200]},
                "cleared": {"count": 0, "deliveries": [] if action == "reset" else
                            [["first", 0], ["second", 0], ["first", 1], ["second", 1],
                             ["deleteFirst", 0], ["deleteSecond", 0]]},
            }, expected
            actual = sample(native, False, root / "c", modules, profile, action)
            assert actual == expected, (profile, action, expected, actual)
            print(profile, action, json.dumps(actual), flush=True)


if __name__ == "__main__":
    main()
