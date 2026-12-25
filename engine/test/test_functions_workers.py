"""Run the native CLI against local Node and Python SDK fixtures."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ENGINE = Path(__file__).resolve().parents[1]


class Workers(unittest.TestCase):
    def run_worker(self, source, services, check, python=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fn = root / "functions"
            fn.mkdir()
            (fn / ("main.py" if python else "index.js")).write_text(source.replace("MARKER_PATH", repr(str(root / "seen"))))
            if python:
                (fn / "requirements.txt").touch()
                (fn / "venv").symlink_to(sys.prefix)
            (root / "firebase.json").write_text(json.dumps({"functions": {"source": "functions"}}))
            probe = """import os, json, urllib.request
def call(host, path, data=None):
    req = urllib.request.Request('http://' + os.environ[host] + path, data, {'Content-Type':'application/json'})
    with urllib.request.urlopen(req, timeout=10) as response:
        return response.read().decode()
"""
            run = subprocess.run([os.environ.get("FEMU_CLI", ENGINE / "build/femu_cli"), "exec",
                                  "--project", "demo-proj", "--only", services, "--profile", "emulator",
                                  "--http-port", "0", "--functions-port", "0", "--pubsub-port", "0", "--tasks-port", "0",
                                  "--", sys.executable, "-c", probe + check],
                                 cwd=root, capture_output=True, text=True, timeout=45)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_node_pubsub(self):
        self.run_worker("""
exports.echo = (req, res) => res.end(process.env.PUBSUB_EMULATOR_HOST || "missing");
exports.echo.__endpoint = {platform:"gcfv2", httpsTrigger:{}};
""", "functions,pubsub", """
assert call('FIREEMU_FUNCTIONS_HOST','/demo-proj/us-central1/echo') == os.environ['PUBSUB_EMULATOR_HOST']
""")

    @unittest.skipIf(sys.prefix == sys.base_prefix, "requires a Firebase Functions virtualenv")
    def test_python_signup(self):
        self.run_worker("""
from pathlib import Path
from firebase_functions import identity_fn
@identity_fn.before_user_created()
def check(event):
    assert event.data.email == 'user@example.org'
    Path(MARKER_PATH).write_text(event.data.email)
""", "functions,auth", """
result = call('FIREBASE_AUTH_EMULATOR_HOST','/identitytoolkit.googleapis.com/v1/accounts:signUp?key=k',
              b'{"email":"user@example.org","password":"secret12","returnSecureToken":true}')
assert json.loads(result)['localId']
assert open('seen').read() == 'user@example.org'
""", python=True)

    @unittest.skipIf(sys.prefix == sys.base_prefix, "requires a Firebase Functions virtualenv")
    def test_python_regions_and_task(self):
        self.run_worker("""
from pathlib import Path
from firebase_functions import tasks_fn, https_fn
regions = ["us-central1", "asia-northeast1"]
@https_fn.on_request(region=regions)
def echo(request):
    return https_fn.Response("ok")
@tasks_fn.on_task_dispatched(region=regions)
def work(request):
    Path(MARKER_PATH).write_text(request.data)
""", "functions", """
import base64, time
for region in ["us-central1", "asia-northeast1"]:
    assert call('FIREEMU_FUNCTIONS_HOST', f'/demo-proj/{region}/echo') == 'ok'
path = '/projects/demo-proj/locations/asia-northeast1/queues/work/tasks'
encoded = base64.b64encode(b'{"data":"received"}').decode()
call('CLOUD_TASKS_EMULATOR_HOST', path, json.dumps({'task': {'httpRequest': {'body': encoded}}}).encode())
for _ in range(100):
    if os.path.exists('seen') and open('seen').read() == 'received':
        break
    time.sleep(.05)
else:
    raise AssertionError("task not received")
""", python=True)


if __name__ == "__main__":
    unittest.main()
