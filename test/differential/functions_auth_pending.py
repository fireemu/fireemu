"""Compare deferred Auth lifecycle deliveries against the Rust runtime."""

import csv
import json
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
    (root / "node_modules").symlink_to(modules, target_is_directory=True)
    (root / "package.json").write_text('{"name":"auth-backlog","main":"index.cjs"}')
    (root / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"},
        "scheduler": {"catchUp": "all", "maxCatchUpRuns": 4096, "overlap": "allow"},
        "functions": {"source": ".", "maxGlobalConcurrency": 1},
    }))
    (root / "index.cjs").write_text("""
const fs = require("node:fs");
const { onSchedule } = require("firebase-functions/v2/scheduler");
const { auth } = require("firebase-functions/v1");
exports.fill = onSchedule({schedule: "* * * * *", timeZone: "UTC"}, async () => {
    while (!fs.existsSync(__dirname + "/release")) await new Promise(setImmediate);
});
exports.first = auth.user().onCreate(user => fs.appendFileSync(__dirname + "/delivered", "first:" + user.uid + "\\n"));
exports.second = auth.user().onCreate(user => fs.appendFileSync(__dirname + "/delivered", "second:" + user.uid + "\\n"));
exports.deleteFirst = auth.user().onDelete(user => fs.appendFileSync(__dirname + "/delivered", "deleteFirst:" + user.uid + "\\n"));
exports.deleteSecond = auth.user().onDelete(user => fs.appendFileSync(__dirname + "/delivered", "deleteSecond:" + user.uid + "\\n"));
""")
    ready = root / "ready.json"
    cmd = [str(binary), "up", "--config", "settings.json", "--only", "auth,functions", "--project", "demo-app",
           "--http-port", "0", "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto",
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
            assert ready.is_file(), log.read_text()
            desc = json.loads(ready.read_text())
            token = desc["controlToken"]
            control = desc["controlUrl"].split("/v1")[0].rstrip("/") + "/v1/sessions/default"
            base = desc.get("uiUrl")
            if not base:
                import re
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
            initial = status().get("authEventsPending")
            post("/clock:advance", {"seconds": 4096 * 60})
            filled = await_value(lambda: (s if s["pending"] + s["running"] == 4096 else None) if (s := status()) else None)
            assert filled["running"] == 1, filled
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
            if action == "reset":
                post("/reset", {"waitForFunctions": True})
            else:
                (root / "release").touch()
                assert post(":awaitIdle", {"timeoutMs": 60000})["idle"]
            end = status().get("authEventsPending")
            delivered = (root / "delivered").read_text().splitlines() if (root / "delivered").exists() else []
            # Normalize backend-specific account IDs by their creation order.
            mapped = [[name, users.index(uid)] for name, uid in (line.split(":") for line in delivered)]
            return {"initial": initial, "held": {"count": waiting, "codes": codes},
                    "cleared": {"count": end, "deliveries": mapped}}
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=5)


def main():
    native, rust, modules = (Path(arg).resolve() for arg in sys.argv[1:])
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
