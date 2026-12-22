"""Run with the native CLI and the path to the SDK smoke node_modules directory."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from firestore_webchannel_document import Subscription
from functions_outbox_records import ROOT, PROJECT, wait_for
from resources_session_scope import call


def check_config(cli, root):
    for name in ("fireemu.toml", "fireemu.config.json"):
        path = root / name
        for value in (1, 32, 262144, 0, 262145, -1):
            path.write_text(f"schemaVersion = 1\n[functions]\nmaxOutboxRecords = {value}\n"
                            if name.endswith("toml") else json.dumps({
                                "schemaVersion": 1, "functions": {"maxOutboxRecords": value}}))
            for override in ("", "32", "0", "262145", "bad"):
                result = subprocess.run([cli, "config", "show", "--config", path], cwd=root,
                                        env=dict(os.environ, FIREEMU_FN_MAX_OUTBOX_RECORDS=override),
                                        capture_output=True, text=True, timeout=5)
                if 1 <= value <= 262144 and override in ("", "32"):
                    assert result.returncode == 0, result.stderr
                    assert f"functions.maxOutboxRecords = {override or value} " in result.stdout
                else:
                    assert result.returncode != 0, (name, value, override)
        path.unlink()


def check_idle(cli, root):
    ready = root / "idle.json"
    args = [cli, "up", "--only", "firestore", "--project", PROJECT, "--http-port", "0",
            "--firestore-port", "0", "--ui-port", "auto", "--owner-stdin", "--ready-file", ready]
    with subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
        try:
            wait_for(lambda: ready.exists() or child.poll() is not None, "idle startup")
            assert ready.exists()
            time.sleep(0.2)
            rss = int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(child.pid)]))
            print(f"Idle RSS {rss} KiB")
            assert 0 < rss <= 5120, rss
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def exercise(cli, sdk, root, hard):
    root.mkdir()
    source = root / "functions"
    source.mkdir()
    (source / "node_modules").symlink_to(sdk, target_is_directory=True)
    (source / "package.json").write_text('{"name":"items","main":"index.cjs"}')
    (source / "index.cjs").write_text("""
const {onDocumentWritten} = require('firebase-functions/v2/firestore');
const {initializeApp} = require('firebase-admin/app');
const {getFirestore} = require('firebase-admin/firestore');
const fs = require('node:fs');
initializeApp();
const db = getFirestore();
exports.onItemWritten = onDocumentWritten('items/{id}', async event => {
  if (event.data.before.exists) return;
  if (event.params.id === '0') fs.writeFileSync(__dirname + '/../endpoint', process.env.FIRESTORE_EMULATOR_HOST);
  while (!fs.existsSync(__dirname + '/../release')) await new Promise(r => setTimeout(r, 10));
  if (fs.existsSync(__dirname + '/../hard')) {
    if (event.params.id !== '0') return;
    for (let i = 0; i < 4096; i += 500) {
      const batch = db.batch();
      for (let j = i; j < Math.min(i + 500, 4096); ++j) {
        batch.set(db.doc('items/extra' + j), {index: j});
      }
      await batch.commit();
    }
    try {
      await db.doc('items/0').update({done: true});
    } catch (error) {
      fs.writeFileSync(__dirname + '/../rejected', String(error.code));
    }
    return;
  }
  await db.doc('items/' + event.params.id).update({done: true});
  fs.appendFileSync(__dirname + '/../done', event.params.id + '\\n');
});
""")
    if hard:
        (root / "hard").touch()
    config = root / "fireemu.config.json"
    config.write_text(json.dumps({"schemaVersion": 1,
                                  "functions": {"source": "functions", "maxGlobalConcurrency": 1,
                                                "maxOutboxRecords": 64}}))
    ready = root / "ready.json"
    log = root / "daemon.log"
    args = [cli, "up", "--only", "functions,firestore", "--project", PROJECT, "--http-port", "0",
            "--firestore-port", "0", "--functions-port", "0", "--ui-port", "auto", "--owner-stdin",
            "--ready-file", ready, "--config", config, "--runner-script", ROOT / "tools/runner-node/femu_runner.mjs"]
    with log.open("w") as stream:
        child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=stream, stderr=subprocess.STDOUT,
                                 env=dict(os.environ, FIREEMU_FN_MAX_OUTBOX_RECORDS="32"))
        try:
            wait_for(lambda: ready.is_file() or child.poll() is not None, "startup")
            info = json.loads(ready.read_text())
            host = "http://" + info["environment"]["FIRESTORE_EMULATOR_HOST"]
            path = f"/v1/projects/{PROJECT}/databases/(default)/documents/items/"
            deadline = time.monotonic() + 20
            for i in range(200):
                while True:
                    code, _, body = call(host, path + str(i), "owner", method="PATCH", payload={"fields": {}})
                    if code == 200:
                        break
                    assert code == 429 and i >= 32 and time.monotonic() < deadline, (i, code, body)
                    if i == 32:
                        if not hard and not (root / "release").exists():
                            endpoint = root / "endpoint"
                            wait_for(lambda: endpoint.exists() and endpoint.stat().st_size, "worker endpoint")
                            database = f"projects/{PROJECT}/databases/(default)"
                            for worker in (True, False):
                                address = endpoint.read_text() if worker else info["environment"]["FIRESTORE_EMULATOR_HOST"]
                                channel = Subscription(address, {"database": database}, database=database, rpc="Write")
                                initial, = channel.poll()
                                channel.forward({"streamToken": initial["streamToken"], "writes": [{"update": {
                                    "name": database + "/documents/items/0",
                                    "fields": {"worker": {"booleanValue": worker}}}}]})
                                result, = channel.poll()
                                if worker:
                                    assert len(result["writeResults"]) == 1, result
                                else:
                                    assert result["error"]["status"] == "RESOURCE_EXHAUSTED", result
                        (root / "release").touch()
                        if hard:
                            rejected = root / "rejected"
                            wait_for(lambda: rejected.exists() and rejected.stat().st_size, "hard refusal")
                            assert rejected.read_text() == "9"
                            assert "active=4128/4128" in log.read_text()
                            status, _, doc = call(host, path + "0", "owner")
                            assert status == 200 and "done" not in doc.get("fields", {}), doc
                            return
                    time.sleep(0.005)
            done = root / "done"
            wait_for(lambda: done.exists() and len(done.read_text().splitlines()) == 200, "worker writes")
            assert set(done.read_text().splitlines()) == set(map(str, range(200)))
            control = info["controlUrl"].split("/v1", 1)[0].rstrip("/")

            def drained():
                status, _, resources = call(control, "/v1/sessions/default/resources", info["controlToken"])
                assert status == 200
                service = next(s for s in resources["services"] if s["service"] == "functions")
                gauge = next(g for g in service["gauges"] if g["id"] == "outbox.records")
                assert gauge["limit"] == 32
                return gauge["current"] == 0

            wait_for(drained, "drain")
            assert "warning: functions: EventOutbox capacity exhausted (active=32/32" in log.read_text()
        except Exception:
            print(log.read_text()[-2000:], file=sys.stderr)
            raise
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


if __name__ == "__main__":
    binary, modules = map(Path.resolve, map(Path, sys.argv[1:]))
    with tempfile.TemporaryDirectory() as scratch:
        check_config(binary, Path(scratch))
        check_idle(binary, Path(scratch))
        exercise(binary, modules, Path(scratch) / "soft", False)
        exercise(binary, modules, Path(scratch) / "hard", True)
