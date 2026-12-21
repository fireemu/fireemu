"""Check spilled Storage object lifetime across two ordinary named sessions."""

import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from storage_large_objects import MIB, request, wait_ready

PROJECT = "demo-storage-snapshot"
SESSION = "/v1/sessions"
DATA = {"owned": b"a" * (2 * MIB), "foreign": b"b" * (3 * MIB)}


def sample(binary, reference, root, profile, order, release):
    root.mkdir()
    spool = root / "spool"
    spool.mkdir()
    config = root / "config.json"
    config.write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "appCheck": {"enabled": False},
        "storage": {"maxObjectBytes": 8 * MIB, "bufferedBodyBudgetBytes": 8 * MIB, "spillObjectBytes": MIB},
    }))
    ready, log = root / "ready", root / "server.log"
    args = [str(binary), "up", "--config", str(config), "--project", PROJECT,
            "--only", "storage", "--storage-port", "0", "--http-port", "0", "--firestore-port", "0",
            "--ui-port", "0", "--ready-file", str(ready), "--owner-stdin"]
    if reference:
        args.extend(["--eventarc-port", "0", "--auth-port", "0", "--hub-port", "0", "--logging-port", "0"])
    with log.open("wb") as logs:
        daemon = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=logs, stderr=logs, cwd=root,
                                  env={**os.environ, "TMPDIR": str(spool)})
        try:
            desc = wait_ready(daemon, ready, log)
            storage = desc["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
            control = urlsplit(desc["controlUrl"]).netloc
            token = desc["controlToken"]
            sizes = {len(blob): name for name, blob in DATA.items()}
            observations = {}

            def files(phase):
                observations[phase] = sorted(sizes[path.stat().st_size] for path in spool.rglob("*")
                                             if path.is_file() and path.stat().st_size in sizes)

            def control_call(method, path, payload=None):
                body = json.dumps(payload).encode() if payload is not None else None
                result = request(control, method, SESSION + path, body, token=token,
                                 extra_headers={"Content-Type": "application/json"})
                assert result[0] == 200, result
                return json.loads(result[2])

            def collection(name):
                return f"/v0/b/{PROJECT}-{name}.appspot.com/o"

            for name in DATA:
                project = f"{PROJECT}-{name}"
                control_call("POST", "", {"name": name, "project": project, "buckets": [project + ".appspot.com"]})
            upload_order = ("owned", "foreign") if order == "ownedFirst" else ("foreign", "owned")
            for name in upload_order:
                assert request(storage, "POST", collection(name) + "?name=blob", DATA[name])[0] == 200
            files("live")
            capture = control_call("POST", "/owned/snapshots", {"name": "scope"})
            listed = control_call("GET", "/owned/snapshots")
            observed_bytes = listed["snapshots"][0]["bytes"]
            assert len(DATA["owned"]) <= observed_bytes < len(DATA["foreign"]), listed
            assert capture["retained"] == listed["retained"] == 1
            files("captured")
            for name in ("foreign", "owned"):
                assert request(storage, "DELETE", collection(name) + "/blob")[0] == 204
                assert request(storage, "GET", collection(name) + "/blob?alt=media")[0] == 404
                files(f"{name} deleted")

            control_call("POST", "/owned/snapshots/scope:restore", {})
            sha = hashlib.sha256(DATA["owned"]).hexdigest()
            assert request(storage, "GET", collection("owned") + "/blob?alt=media") == (
                200, None, (len(DATA["owned"]), sha)
            )
            assert request(storage, "GET", collection("foreign") + "/blob?alt=media")[0] == 404
            files("restored")
            assert request(storage, "DELETE", collection("owned") + "/blob")[0] == 204
            if release == "dropSnapshot":
                control_call("DELETE", "/owned/snapshots/scope")
            else:
                control_call("DELETE", "/owned")
            files("released")
            return observations
        finally:
            daemon.stdin.close()
            try:
                daemon.wait(timeout=8)
            except subprocess.TimeoutExpired:
                daemon.terminate()
                daemon.wait(timeout=5)


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-named-snapshot-ownership.tsv"
    failures = []
    with table.open(newline="") as rows:
        for row in csv.DictReader(rows, delimiter="\t"):
            case = tuple(row[key] for key in ("Profile", "Order", "Release"))
            with tempfile.TemporaryDirectory(prefix="femu-named-spill-") as tmp:
                root = Path(tmp)
                expected = sample(reference, True, root / "rust", *case)
                actual = sample(native, False, root / "c", *case)
            assert expected == {"live": ["foreign", "owned"], "captured": ["foreign", "owned"],
                                "foreign deleted": ["owned"], "owned deleted": ["owned"],
                                "restored": ["owned"], "released": []}, expected
            print(json.dumps({"case": case, "rust": expected, "c": actual}), flush=True)
            if actual != expected:
                failures.append(case)
    assert not failures, failures


if __name__ == "__main__":
    main()
