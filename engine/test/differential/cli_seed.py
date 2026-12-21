"""Exercise the readiness protocol against a live private suite."""

import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def query():
    conn = http.client.HTTPConnection(os.environ["FIRESTORE_EMULATOR_HOST"], timeout=5)
    orders = [{"field": {"fieldPath": key}, "direction": direction}
              for key, direction in (("a", "ASCENDING"), ("b", "DESCENDING"))]
    body = {"structuredQuery": {"from": [{"collectionId": "items"}], "orderBy": orders}}
    conn.request("POST", "/v1/projects/demo-app/databases/(default)/documents:runQuery", json.dumps(body),
                 {"Content-Type": "application/json", "Authorization": "Bearer owner"})
    response = conn.getresponse()
    assert response.status == 200, response.read()
    conn.close()


def main():
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        indexes = root / "sub" / "indexes.json"
        args = [binary, "exec", "--only", "firestore", "--firestore-port", "0", "--hub-port", "0",
                "--logging-port", "0", "--write-missing-indexes=sub/indexes.json", "--log-verbosity", "quiet",
                "--", sys.executable, Path(__file__).resolve(), "query"]
        subprocess.run(args, cwd=root, timeout=20, check=True)
        doc = json.loads(indexes.read_text())
        assert len(doc["indexes"]) == 1 and doc["indexes"][0]["collectionGroup"] == "items"
        doc["preserved"] = True
        indexes.write_text(json.dumps(doc))
        subprocess.run(args, cwd=root, timeout=20, check=True)
        assert json.loads(indexes.read_text()) == doc
        ready, seeded = root / "ready", root / "seeded"
        flags = ["--only", "auth", "--http-port", "0", "--ui-port", "0", "--hub-port", "auto",
                 "--logging-port", "0", "--project", "demo-seed-test", "--ready-file", ready,
                 "--seed-ready-file", seeded, "--log-verbosity", "quiet"]
        seed = 'test -s ready && test ! -e seeded && test -n "$FIREBASE_AUTH_EMULATOR_HOST" && echo ok > marker'
        with subprocess.Popen([binary, "up", *flags, "--owner-stdin", "--seed", seed], cwd=root,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            try:
                deadline = time.monotonic() + 15
                while not seeded.exists() and p.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert seeded.exists(), p.returncode
                assert (root / "marker").read_text() == "ok\n"
                doc = json.loads(seeded.read_text())
                assert doc.pop("seed") == {"status": "completed"}
                assert doc == json.loads(ready.read_text())
                child = subprocess.run([binary, "exec", "--attach", "-P", "demo-seed-test", "--", "sh", "-c",
                                        'test -n "$FIREBASE_AUTH_EMULATOR_HOST" && exit 7'], cwd=root, timeout=10)
                if child.returncode != 7 or p.poll() is not None:
                    raise AssertionError("Expected exit status 7 with the parent still running")
            finally:
                output = p.communicate(timeout=15)
                assert p.returncode == 0, output
        if seeded.exists() or ready.exists():
            raise AssertionError("Unexpected seed or ready file")
        for script, code in ((seed, 0), ("exit 3", 1)):
            result = subprocess.run([binary, "exec", *flags, "--seed", script, "--", "sh", "-c",
                                     "test -s seeded && touch ran"], cwd=root, timeout=15, capture_output=True)
            assert result.returncode == code, result
            assert (root / "ran").exists() == (code == 0)
            (root / "ran").unlink(missing_ok=True)
            if seeded.exists() or ready.exists():
                raise AssertionError("Unexpected seed or ready file")
        seeded.write_text("keep")
        result = subprocess.run([binary, "exec", *flags, "--seed", "touch ran", "--", "true"], cwd=root, timeout=15)
        assert result.returncode == 1 and seeded.read_text() == "keep" and not (root / "ran").exists()


if __name__ == "__main__":
    query() if sys.argv[1] == "query" else main()
