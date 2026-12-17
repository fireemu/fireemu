#!/usr/bin/env python3
"""Compare Hosting validation, plan reasons and actual listeners."""
import csv
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from fixed_ports import free_port

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/hosting-config.tsv"


def configuration(defect, form):
    emulators = {name: {"port": free_port()} for name in
                 "firestore hosting auth storage hub logging ui eventarc tasks".split()}
    site = {"public": "public"}
    if form == "array" and defect not in ("unnamed", "target"):
        site["site"] = "web"
    if defect == "absent":
        del site["public"]
    elif defect in ("number", "file", "empty", "missing"):
        site["public"] = dict(number=1, file="firebase.json", empty="", missing="missing")[defect]
    elif defect in ("rewrites", "redirects", "headers"):
        site[defect] = {}
    elif defect in ("rule", "regex"):
        site["rewrites"] = [1 if defect == "rule" else {"regex": "a{bad}"}]
    elif defect in ("target", "both"):
        site["target"] = "web"
        if defect == "both":
            site["site"] = "web"
    elif defect in ("host", "port"):
        emulators["hosting"][defect] = 42 if defect == "host" else 65536
    section = [site] if form == "array" else site
    return {"hosting": {"string": "bad", "emptyArray": []}.get(defect, section), "emulators": emulators}


def listening(port):
    with socket.socket() as sock:
        return port <= 65535 and sock.connect_ex(("127.0.0.1", port)) == 0


def run(binary, root, row, config):
    command = row["Command"]
    args = dict(up=["up", "--ready-file", "ready"], plan=["up", "--plan"], lint=["config", "lint"])[command]
    only = dict(default="", hosting="hosting", mixed="hosting,firestore", others="firestore")[row["Selection"]]
    if only:
        args.extend(["--only", only])
    ready = root / "ready"
    ready.unlink(missing_ok=True)
    with (root / "out").open("w+") as out, (root / "err").open("w+") as err:
        child = subprocess.Popen([binary, *args, "--firebase-json", "firebase.json"], cwd=root,
                                 env={**os.environ, "TMPDIR": str(root)}, stdout=out, stderr=err)
        try:
            deadline = time.monotonic() + 20
            while child.poll() is None and not ready.exists():
                if time.monotonic() > deadline:
                    raise TimeoutError((binary, row))
                time.sleep(.015)
            state = json.loads(ready.read_text()) if ready.exists() else {}
            announced = urlsplit(state.get("hostingUrl") or "").port
            port = announced or config["emulators"]["hosting"]["port"]
            ports = listening(port), listening(config["emulators"]["firestore"]["port"])
            if row["Defect"] == "empty" and ports[0]:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", "/marker.txt")
                    assert conn.getresponse().read() == b"served from the project directory"
                finally:
                    conn.close()
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        err.seek(0)
        out.seek(0)
        errors = [line.rstrip() for line in err if "hosting" in line.lower() or line.startswith(("error:", "    "))]
        reasons = [line.strip() for line in out if line.strip().startswith(("skipped: hosting:", "hosting    off"))]
        return child.returncode, errors, reasons, ports


def main():
    binaries = [Path(name).resolve() for name in sys.argv[1:]]
    assert len(binaries) == 2
    failures = 0
    with TABLE.open() as table, tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "public").mkdir()
        (root / "marker.txt").write_text("served from the project directory")
        for count, row in enumerate(csv.DictReader(table, delimiter="\t"), 1):
            config = configuration(row["Defect"], row["Form"])
            (root / "firebase.json").write_text(json.dumps(config))
            native, reference = [run(binary, root, row, config) for binary in binaries]
            if native != reference:
                print(row, native, reference, flush=True)
                failures += 1
    print(f"Hosting configuration: {count} rows, {failures} differences")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
