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
    def run_worker(self, source, services, check, python=False, seed=None, dotenv=None, passthrough=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fn = root / "functions"
            fn.mkdir()
            if dotenv is not None:
                (fn / ".env").write_text(dotenv)
            (fn / ("main.py" if python else "index.js")).write_text(source.replace("MARKER_PATH", repr(str(root / "seen"))))
            if python:
                (fn / "requirements.txt").touch()
                (fn / "venv").symlink_to(sys.prefix)
            (root / "firebase.json").write_text(json.dumps({"functions": {"source": "functions"}}))
            if seed is not None:
                (root / "fireemu.toml").write_text(f"schemaVersion = 1\n[daemon]\nseed = {seed}\n")
            probe = """import os, json, urllib.request
def call(host, path, data=None):
    req = urllib.request.Request('http://' + os.environ[host] + path, data, {'Content-Type':'application/json'})
    with urllib.request.urlopen(req, timeout=10) as response:
        return response.read().decode()
"""
            env = dict(os.environ, TZ="Asia/Tokyo")
            env.pop("FIREEMU_FN_PASSTHROUGH_ENV", None)
            if passthrough:
                env["FIREEMU_FN_PASSTHROUGH_ENV"] = passthrough
            run = subprocess.run([os.environ.get("FEMU_CLI", ENGINE / "build/femu_cli"), "exec",
                                  *(["--config", "fireemu.toml"] if seed is not None else []),
                                  "--firebase-json", "firebase.json", "--project", "demo-proj", "--only", services, "--profile", "emulator",
                                  "--http-port", "0", "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0", "--functions-port", "0", "--pubsub-port", "0", "--tasks-port", "0",
                                  "--", sys.executable, "-c", probe + check],
                                 cwd=root, env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            return (root / "seen").read_text() if (root / "seen").exists() else None

    def test_event_id_across_starts(self):
        def first(seed=None):
            return self.run_worker("""
exports.created = event => {
  if (process.env.TZ !== 'UTC' || new Date().getTimezoneOffset() !== 0) throw Error('not UTC');
  require('fs').writeFileSync(MARKER_PATH, event.id);
};
exports.created.__endpoint = {platform:"gcfv2", eventTrigger:{
  eventType:"google.cloud.firestore.document.v1.created", eventFilterPathPatterns:{document:"items/{id}"}}};
""", "functions,firestore", """
import time, pathlib
url = 'http://' + os.environ['FIRESTORE_EMULATOR_HOST'] + '/v1/projects/demo-proj/databases/(default)/documents/items/one'
req = urllib.request.Request(url, b'{"fields":{}}', {'Authorization':'Bearer owner','Content-Type':'application/json'}, method='PATCH')
urllib.request.urlopen(req, timeout=5).close()
for _ in range(200):
    if pathlib.Path("seen").exists(): break
    time.sleep(.025)
assert pathlib.Path("seen").read_text()
""", seed=seed)
        self.assertNotEqual(first(), first())
        self.assertEqual(first(42), first(42))

    def test_worker_writes_after_reset(self):
        self.run_worker("""
process.on('SIGTERM', () => {
  const url = 'http://' + process.env.FIRESTORE_EMULATOR_HOST + '/v1/projects/demo-proj/databases/(default)/documents/items/stale';
  require('http').request(url, {method:'PATCH',headers:{authorization:'Bearer owner','content-type':'application/json'}})
    .on('error', () => {}).end('{"fields":{}}');
});
exports.echo = (req,res) => res.end('ok');
exports.echo.__endpoint = {platform:'gcfv2', httpsTrigger:{}};
""", "functions,firestore", """
def control(path, body=b'{}'):
    req = urllib.request.Request(os.environ['FIREEMU_CONTROL_URL'] + 'sessions/default/' + path, body,
        {'Authorization':'Bearer ' + os.environ['FIREEMU_CONTROL_TOKEN'], 'Content-Type':'application/json'})
    urllib.request.urlopen(req, timeout=10).close()
control('snapshots', b'{"name":"clean"}')
for action in ['snapshots/clean:restore'] + ['reset'] * 50:
    control(action)
    url = 'http://' + os.environ['FIRESTORE_EMULATOR_HOST'] + '/v1/projects/demo-proj/databases/(default)/documents/items/stale'
    try:
        urllib.request.urlopen(urllib.request.Request(url, headers={'Authorization':'Bearer owner'}), timeout=5)
    except urllib.error.HTTPError as error:
        assert error.code == 404, error
    else:
        raise AssertionError(action)
""")

    def test_node_timezone(self):
        for dotenv, passthrough, expected in [
            (None, None, "UTC/0"),
            ("TZ=Asia/Tokyo\n", None, "Asia/Tokyo/-540"),
            (None, "TZ", "Asia/Tokyo/-540"),
            ("TZ=UTC\n", "TZ", "UTC/0"),
        ]:
            self.run_worker("""
exports.zone = (req, res) => res.end(process.env.TZ + "/" + new Date("2026-07-01T20:00:00Z").getTimezoneOffset());
exports.zone.__endpoint = {platform:"gcfv2", httpsTrigger:{}};
""", "functions", f"""
assert call('FIREEMU_FUNCTIONS_HOST','/demo-proj/us-central1/zone') == {expected!r}
""", dotenv=dotenv, passthrough=passthrough)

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
