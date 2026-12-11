#!/usr/bin/env python3
"""Compare raw, structured, bounded and restarted worker logs through the public UI."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen


KEYS = ("logs", "logRecords", "logScopes")
HANDLER = """
const {onRequest} = require("firebase-functions/v2/https");
exports.probe = onRequest((req, res) => {
    switch (req.path) {
        case "/raw": process.stderr.write("fixture-raw\\n"); break;
        case "/console": console.log("fixture-console"); break;
        case "/long": process.stderr.write("fixture-long-" + "x".repeat(270000) + "\\n"); break;
        case "/overflow":
            process.stderr.write(Array.from({length: 1001}, (_, index) => "fixture-ring-" + index).join("\\n") + "\\n");
            break;
        case "/after": process.stderr.write("fixture-new-runner\\n"); break;
    }
    res.send("ok");
});
"""


def wait_until(action, predicate, context):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = action()
        if predicate(result):
            return result
        time.sleep(0.02)
    raise AssertionError(context)


def sample(binary, sdk, profile, root, reference):
    src = root / "codebase"
    src.mkdir(parents=True)
    (src / "node_modules").symlink_to(sdk, target_is_directory=True)
    (src / "package.json").write_text('{"name":"worker-logs-fixture","main":"index.cjs"}')
    (src / "index.cjs").write_text(HANDLER)
    (src / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False}, "functions": {"source": "."},
    }))
    ready = root / "ready.json"
    runner = Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs"
    argv = [str(binary), "up", "--only", "functions", "--project", "demo-app", "--http-port", "0",
            "--firestore-port", "0", "--functions-port", "0", "--tasks-port", "0", "--ui-port", "auto",
            "--owner-stdin", "--config", "settings.json", "--ready-file", str(ready)]
    argv += (["--eventarc-port", "0", "--hub-port", "auto", "--logging-port", "0"] if reference
             else ["--runner-script", str(runner)])
    diagnostic = root / "daemon.log"
    with diagnostic.open("wb") as output:
        child = subprocess.Popen(argv, cwd=src, stdin=subprocess.PIPE, stdout=output, stderr=subprocess.STDOUT)
        try:
            def ui_ready():
                if child.poll() is not None:
                    raise AssertionError(diagnostic.read_text())
                if not ready.is_file():
                    return None
                descriptor = json.loads(ready.read_text())
                match = re.search(r"Emulator UI: (http://127\.0\.0\.1:[0-9]+)", diagnostic.read_text())
                url = descriptor.get("uiUrl") or (match[1] if match else None)
                return (descriptor, url) if url else None

            descriptor, base = wait_until(ui_ready, bool, "public UI did not start")
            ui = re.sub(r"/ui/?$", "", base.rstrip("/")) + "/ui/api/functions"
            auth = {"Authorization": "Bearer " + descriptor["controlToken"], "Content-Type": "application/json"}

            def fetch():
                with urlopen(Request(ui, headers=auth), timeout=5) as response:
                    body = json.load(response)
                assert all(key in body for key in KEYS), body.keys()
                return body

            def projection(body):
                return {key: body[key] for key in KEYS}

            def invoke(route):
                with urlopen(http + route, timeout=5) as response:
                    assert response.read() == b"ok"

            results = {}
            body = fetch()
            http = "http://" + body["functionsAddr"] + "/demo-app/us-central1/probe"
            results["initial"] = projection(body)
            for phase, suffix in (("raw", "fixture-raw"), ("console", "fixture-console"),
                                  ("long", "...[truncated]"), ("overflow", "fixture-ring-1000")):
                invoke("/" + phase)
                body = wait_until(fetch, lambda data: any(line.endswith(suffix) for line in data["logs"]),
                                  f"worker log for phase {phase!r} was not observed")
                results[phase] = projection(body)
            old_identity = results["overflow"]["logScopes"][0]["runner"]
            control = descriptor["controlUrl"].split("/v1", 1)[0].rstrip("/")
            with urlopen(Request(control + "/v1/sessions/default/reset", headers=auth, data=b"{}"), timeout=10) as response:
                assert response.status == 200
            body = wait_until(fetch, lambda data: data["status"]["runnerAlive"] and
                              data["logScopes"][0]["runner"] != old_identity, "worker did not restart")
            results["reset"] = projection(body)
            invoke("/after")
            body = wait_until(fetch, lambda data: "fixture-new-runner" in data["logs"], "new worker log was not observed")
            results["after"] = projection(body)
            return results
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=8)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    for profile in ("strict", "emulator"):
        with tempfile.TemporaryDirectory(prefix="femu-worker-logs-") as scratch:
            root = Path(scratch)
            rust = sample(reference, sdk, profile, root / "rust", True)
            c = sample(native, sdk, profile, root / "c", False)
            for phase in rust:
                assert c[phase] == rust[phase], (
                    profile, phase, c[phase]["logScopes"], rust[phase]["logScopes"],
                    c[phase]["logs"][-1:][0][:120] if c[phase]["logs"] else "",
                    rust[phase]["logs"][-1:][0][:120] if rust[phase]["logs"] else "",
                )
                print(json.dumps({"profile": profile, "phase": phase, "scope": c[phase]["logScopes"][0],
                                  "records": len(c[phase]["logRecords"])}), flush=True)
            assert c["raw"]["logs"] == ["fixture-raw"]
            assert c["console"]["logs"][-1] == "info fixture-console"
            assert c["long"]["logRecords"][-1]["truncated"] is True
            assert c["overflow"]["logScopes"][0]["truncated"] is True
            assert c["after"]["logRecords"][0]["cursor"] == "0"


if __name__ == "__main__":
    main()
