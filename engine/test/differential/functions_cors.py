"""Check strict CORS configuration through the CLI and worker environment."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from config_show_functions import RUNNER, http_function, start_runner

cli = Path(sys.argv[1]).resolve()
key = "FIREEMU_FN_ALLOW_LOCALHOST_ORIGINS"
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    source = root / "codebase"
    source.mkdir()
    (source / "runner.py").write_text(f'import os\nopen("flag", "w").write(os.getenv("{key}", ""))\n' + RUNNER)
    (source / "discovery.json").write_text(json.dumps({"functions": [http_function("visible")]}))
    cases = Path(__file__).resolve().parents[2] / "verification/pict/cors.tsv"
    for row in csv.DictReader(cases.read_text().splitlines(), delimiter="\t"):
        os.environ.pop(key, None)
        options = {"source": "codebase", "runner": [sys.executable, "runner.py"]}
        toml = root / "fireemu.toml"
        setting = row["Config"]
        if setting != "absent":
            options["allowLocalhostOrigins"] = setting == "true"
        toml.write_text("schemaVersion = 1\n[functions]\n" + ("" if setting == "absent" else f"allowLocalhostOrigins = {setting}\n"))
        if row["Env"] != "absent":
            setting = os.environ[key] = row["Env"]
        expected = setting in ("true", "1")
        rows = json.loads(subprocess.check_output([cli, "config", "show", "--config", toml, "--json"], cwd=root))
        assert next(r["value"] for r in rows if r["key"] == "functions.allowLocalhostOrigins") is expected
        (root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "profile": row["Profile"], "functions": options}))
        start_runner(cli, root, False)
        assert "is not implemented by femu_cli" not in (root / "startup.log").read_text()
        assert (source / "flag").read_text() == str(int(expected and row["Profile"] == "strict")), row

# Exercise the real SDK behind both the daemon proxy and the worker supervisor.
if modules := os.getenv("FIREEMU_TEST_NODE_MODULES"):
    import time
    from urllib.request import Request, urlopen

    runner = Path(__file__).resolve().parents[2] / "tools/runner-node/femu_runner.mjs"
    for mode in ("default", "toml", "env"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "codebase"
            source.mkdir()
            (source / "node_modules").symlink_to(modules)
            (source / "package.json").write_text('{"main":"index.js"}')
            (source / "index.js").write_text("""
const {onRequest} = require("firebase-functions/v2/https");
exports.probe = onRequest({cors: ["https://prod.example"]}, (req, res) => res.end("ok"));
""")
            if mode == "env":
                (source / "package.json").write_text('{"type":"module"}')
                (source / "index.js").write_text("""
import {onRequest} from "firebase-functions/v2/https";
export const probe = onRequest({cors: ["https://prod.example"]}, (req, res) => res.end("ok"));
""")
            os.environ.pop(key, None)
            if mode == "env":
                os.environ[key] = "true"
            config = root / "fireemu.toml"
            config.write_text('schemaVersion = 1\nprofile = "strict"\n[functions]\nsource = "codebase"\n' +
                              ('allowLocalhostOrigins = true\n' if mode == "toml" else ''))
            ready = root / "ready.json"
            command = [cli, "up", "--only", "functions", "--project", "demo-cors", "--config", config,
                       "--owner-stdin", "--ready-file", ready, "--http-port", "0", "--firestore-port", "0",
                       "--functions-port", "0", "--tasks-port", "0", "--runner-script", runner]
            log = root / "startup.log"
            with log.open("wb") as output, subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE,
                                                           stdout=output, stderr=subprocess.STDOUT) as child:
                try:
                    deadline = time.monotonic() + 15
                    while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.05)
                    assert ready.exists(), log.read_text()
                    url = json.loads(ready.read_text())["functionsUrl"].rstrip("/") + "/demo-cors/us-central1/probe"
                    for origin in ("http://localhost:3000", "http://127.0.0.1:5173", "http://[::1]:3000"):
                        for method in ("OPTIONS", "GET", "POST"):
                            with urlopen(Request(url, method=method, headers={"Origin": origin}), timeout=5) as response:
                                assert response.status == (204 if method == "OPTIONS" else 200)
                                assert response.read() == (b"" if method == "OPTIONS" else b"ok")
                                assert (response.headers.get("Access-Control-Allow-Origin") == origin) == (mode != "default")
                                if mode != "default":
                                    assert "Origin" in response.headers["Vary"]
                finally:
                    child.stdin.close()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
            messages = log.read_text()
            assert "is not implemented by femu_cli" not in messages, messages
            assert messages.count("note: strict profile did not grant CORS") == int(mode == "default"), messages
