"""Run with a Python 3.12 venv containing firebase-functions as the sole argument."""
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from differential.hosting import fetch

ROOT = Path(__file__).resolve().parents[1]
NODE = """
for (const generation of [1, 2]) {
  const handler = (req, res) => res.json([req.get('host'), req.get('x-forwarded-host'), req.get('x-forwarded-proto')]);
  handler.__femuTrigger = {generation, trigger: {type: 'http', callable: false}};
  exports['probe' + generation] = handler;
}
"""
PYTHON = """
from firebase_functions import https_fn
from flask import Flask, request

app = Flask(__name__)
@app.route('/<name>/slash/')
@app.route('/<name>/info')
def info(name):
    return [request.host, request.headers.get('X-Forwarded-Host'), request.headers.get('X-Forwarded-Proto')]

@https_fn.on_request()
def probe1(req):
    with app.request_context(req.environ):
        return app.full_dispatch_request()

@https_fn.on_request()
def probe2(req):
    return probe1(req)
"""
# The Python SDK only declares gen2. Exercise the same Flask handler under gen1 proxy rules
# by changing just its test manifest, leaving HTTP dispatch and the worker unchanged.
DRIVER = """
import sys
sys.path.insert(0, {runner!r})
from fireemu_runner import manifest
original = manifest.build_manifest
def describe(*args, **kwargs):
    result = original(*args, **kwargs)
    for spec in result['functions']:
        if spec['name'] == 'probe1':
            spec['generation'] = 1
    return result
manifest.build_manifest = describe
import os
if os.environ.pop("FIREEMU_PYTHON_WATCH", None) == "1":
    from fireemu_runner.reload import supervise as run
else:
    from fireemu_runner.main import run
sys.exit(run(sys.argv[1:]))
"""


def check(root, runtime, exact, rows, venv):
    source = root / "functions"
    source.mkdir()
    (root / "public").mkdir()
    env = dict(os.environ, FIREEMU_RUNNER_NODE=str(ROOT / "tools/runner-node/femu_runner.mjs"))
    settings = {"source": "functions"}
    if runtime == "python":
        settings["runtime"] = "python312"
        (source / "venv").symlink_to(venv, target_is_directory=True)
        (source / "main.py").write_text(PYTHON)
        (source / "requirements.txt").write_text("firebase-functions\n")
        driver = root / "runner.py"
        driver.write_text(DRIVER.format(runner=str(ROOT / "tools/runner-python")))
        env["FIREEMU_RUNNER_PYTHON"] = str(driver)
    else:
        (source / "package.json").write_text('{"main":"index.js"}')
        (source / "index.js").write_text(NODE)
    rules = [{"source": f"/{name}/**", "function": name} for name in ("probe1", "probe2")]
    (root / "firebase.json").write_text(json.dumps({"functions": settings, "hosting": {"public": "public", "rewrites": rules}}))
    (root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "productionExact": exact}))
    ready = root / "ready.json"
    cmd = [ROOT / "build/femu_cli", "up", "--only", "functions,hosting", "--project", "demo-test",
           "--config", "settings.json", "--firebase-json", "firebase.json", "--owner-stdin", "--ready-file", ready,
           "--functions-port", "0", "--hosting-port", "0", "--http-port", "0", "--hub-port", "auto",
           "--ui-port", "auto", "--logging-port", "0"]
    with subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 30
            while not ready.exists():
                assert proc.poll() is None and time.monotonic() < deadline, (runtime, exact)
                time.sleep(.05)
            state = json.loads(ready.read_text())
            fn = state["functionsUrl"].rstrip("/")
            site = state["hostingUrl"].rstrip("/")
            for row in rows:
                name = "probe" + row["gen"]
                hosted = row["route"] == "hosting"
                base = site if hosted else fn
                prefix = "" if hosted else "/demo-test/us-central1/" + name
                path = prefix + "/" + name
                headers = {"X-Forwarded-Proto": "forged"}
                if hosted:
                    headers["X-Forwarded-Host"] = "forged"
                status, body, _ = fetch(base, path + "/info", headers=headers)
                # Strict forwarding replaces the caller protocol even when productionExact is off.
                expected = [urlsplit(fn).netloc, urlsplit(site).netloc if hosted else None, "https"]
                assert status == 200 and json.loads(body) == expected, (row, status, body, expected)
                if runtime == "python":
                    status, _, fields = fetch(base, path + "/slash")
                    assert status == 308, (row, status, fields)
                    target = urlsplit(fields["location"])
                    assert target.netloc == expected[0] and target.path == f"/{name}/slash/", (row, target)
                print("passed", row, flush=True)
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    with (ROOT / "verification/pict/functions-forwarding.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    for language in ("node", "python"):
        for mode in ("false", "true"):
            with tempfile.TemporaryDirectory() as scratch:
                selected = [r for r in cases if r["runtime"] == language and r["exact"] == mode]
                check(Path(scratch), language, mode == "true", selected, Path(sys.argv[1]).resolve())
