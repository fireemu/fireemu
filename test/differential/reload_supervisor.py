"""Check warning deduplication, changed syntax errors and recovery across log levels."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from firestore_rest_h2c import DOCS, PROJECT, h1_request, stop_server


def observe(binary, mode="info"):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        rules, config, ready = (root / name for name in ("firestore.rules", "config.json", "ready"))
        template = "service cloud.firestore { match /databases/{db}/documents/{doc=**} { allow read: if %s; } }"
        rules.write_text(template % "false")
        config.write_text(json.dumps({"schemaVersion": 1, "rules": {"source": str(rules)}}))
        child = subprocess.Popen([binary, "up", "--log-verbosity", mode, "--only", "firestore", "--project", PROJECT, "--config", str(config),
                                  "--http-port", "0", "--firestore-port", "0", "--hub-port", "0", "--logging-port", "0",
                                  "--ready-file", str(ready), "--owner-stdin"], stdin=subprocess.PIPE,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists() or not ready.stat().st_size:
                assert child.poll() is None and time.monotonic() < deadline, "startup failed"
                time.sleep(0.03)
            port = int(json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"].rsplit(":", 1)[1])
            path = DOCS + "/items/missing"
            before = h1_request(port, "GET", path)[0]
            if mode == "info":
                rules.unlink()
                time.sleep(2.1)
            else:
                rules.write_text("bad")
                time.sleep(1.4)
                rules.write_text("\nservice cloud.firestore { match /x { allow read: if ; } }")
                time.sleep(2.2)
            missing = h1_request(port, "GET", path)[0]
            rules.write_text(template % "true")
            deadline = time.monotonic() + 6
            while True:
                after = h1_request(port, "GET", path)[0]
                if after != before or time.monotonic() >= deadline:
                    break
                time.sleep(0.1)
        finally:
            stop_server(child)
        label = b"reload scan failed" if mode == "info" else b"reload failed"
        return before, missing, after, child.stderr.read().count(b"Firestore rules " + label)


if __name__ == "__main__":
    for mode in ("info", "quiet", "silent"):
        reference = observe(sys.argv[2], mode)
        native = observe(sys.argv[1], mode)
        assert native == reference == (403, 403, 404, 1 if mode == "info" else 2), (mode, native, reference)
    print("Reload supervisor: 12 checks, 0 differences")
