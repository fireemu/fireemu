#!/usr/bin/env python3
"""What `up` says when it cannot bind a port, and where a default port moves, compared with the reference.

Every row starts both programs on the same ports while this test holds some of them. Only the lines about listeners are
compared: the reference stops later for want of its own runner when Functions is configured.
"""

import argparse
import csv
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

from fixed_ports import free_port

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/busy-ports.tsv"
# The order in which the listeners open: of two busy ports the first one is named.
SERVICES = ("firestore", "auth", "storage", "hosting", "functions", "eventarc", "tasks", "pubsub", "database", "logging", "ui")
DEFAULTS = {"firestore": 8080, "hosting": 5000, "eventarc": 9299, "tasks": 9499, "hub": 4400, "ui": 4000, "logging": 4500}
PROJECT = "demo-busy"
ABSENT = "192.0.2.1"
RULES = "rules_version='2'; service firebase.storage { match /b/{b}/o { match /{x=**} { allow read: if true; } } }"


def hold(address, port):
    """Listen on a port, or return None when something else on this machine already does."""
    held = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET)
    held.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        held.bind((address, port))
        held.listen()
        return held
    except OSError:
        held.close()
        return None


def dead_process():
    child = subprocess.Popen(["true"])
    child.wait()
    return child.pid


def write_locator(path, kind):
    path.unlink(missing_ok=True)
    if kind == "none":
        return
    document = {"version": "0", "origins": [], "pid": dead_process() if kind == "dead" else os.getpid(), "fireemuControlToken": "t"}
    if kind == "tokenless":
        del document["fireemuControlToken"]
    path.write_text("{not json" if kind == "foreign_json" else json.dumps(document))
    path.chmod(0o666 if kind == "writable" else 0o600)


def listener_lines(text):
    return [line for line in text.splitlines()
            if line.startswith("error: bind ") or "unable to start on port" in line or "initialize server" in line and "error: bind " in text]


def start(binary, root, locator_kind):
    write_locator(root / f"hub-{PROJECT}.json", locator_kind)
    ready = root / "ready.json"
    ready.unlink(missing_ok=True)
    log = root / "log"
    with log.open("wb") as output:
        child = subprocess.Popen([binary, "up", "--config", root / "fireemu.json", "--project", PROJECT, "--ready-file", ready],
                                 cwd=root, stdin=subprocess.DEVNULL, stdout=output, stderr=output,
                                 env={**os.environ, "TMPDIR": str(root)})
        try:
            deadline = time.monotonic() + 30
            while child.poll() is None and not ready.exists():
                if time.monotonic() > deadline:
                    raise AssertionError(("no answer", binary, log.read_text()))
                time.sleep(0.02)
            started = child.poll() is None
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGTERM)
                child.wait(timeout=20)
    text = log.read_text(errors="replace")
    if "Sanitizer" in text:
        raise AssertionError(text)
    lines = listener_lines(text)
    return {"failed": any(line.startswith("error: bind ") for line in lines), "lines": lines, "started": started}


def emulators(row):
    """The `emulators` object of a row, and the addresses to occupy."""
    service, address = row["Service"], "::1" if row["Host"] == "v6" else "127.0.0.1"
    entries = {name: {"port": free_port()} for name in (*SERVICES, "hub")}
    entry = entries[service]
    if row["Port"] == "default":
        entry["port"] = DEFAULTS[service]
    port = entry["port"]
    if row["Host"] == "v6":
        entry["host"] = "::1"
    if row["Fault"] == "no_address":
        entry["host"] = ABSENT
    busy = []
    if row["Fault"].startswith("busy"):
        busy = [(address, port)]
    if row["Fault"] == "busy_run":
        busy += [(address, port + 1), (address, port + 2)]
    if row["Fault"] == "busy_two":
        other = "database" if service != "database" else "storage"
        busy.append(("127.0.0.1", entries[other]["port"]))
    if row["Port"] == "default":
        del entry["port"]
        if not entry:
            del entries[service]
    return entries, busy


def compare(native, reference, root, row):
    entries, busy = emulators(row)
    functions = row["Service"] in ("functions", "eventarc", "tasks")
    project = {"emulators": entries, "storage": {"rules": "storage.rules"}}
    if functions:
        project["functions"] = {"source": "functions"}
    if row["Service"] == "hosting":
        project["hosting"] = {"public": "public"}
    (root / "firebase.json").write_text(json.dumps(project))
    (root / "fireemu.json").write_text(json.dumps({
        "schemaVersion": 1, "firebaseJson": "firebase.json",
        "network": {"allowNonLoopbackHosts": row["Fault"] == "no_address"}}))
    held = [hold(*address) for address in busy]
    try:
        got, expected = start(native, root, row["Locator"]), start(reference, root, row["Locator"])
    finally:
        for item in held:
            if item:
                item.close()
    if functions:
        # Both go on to start Functions, which needs an SDK in one and a bundled runner in the other.
        got.pop("started"), expected.pop("started")
    if got != expected:
        raise AssertionError((row, "C", got, "reference", expected))
    return expected


def check_configured_port_is_kept(native, reference, root):
    """A moved default port leaves the ports alone that other services are configured on.

    This differs from the reference on purpose: its Eventarc takes the port that Pub/Sub or Database is configured on, and
    that service then cannot start. The reference's answer is checked too, to notice when it changes."""
    entries = {name: {"port": free_port()} for name in SERVICES if name != "eventarc"}
    entries["database"]["port"] = DEFAULTS["eventarc"] + 1
    (root / "firebase.json").write_text(json.dumps({"emulators": entries, "functions": {"source": "functions"}}))
    held = hold("127.0.0.1", DEFAULTS["eventarc"])
    try:
        lines, theirs = (start(binary, root, "none")["lines"] for binary in (native, reference))
    finally:
        if held:
            held.close()
    moved = "warning: Eventarc emulator unable to start on port 9299, starting on 9301 instead"
    if lines != [moved]:
        raise AssertionError(lines)
    if theirs[:1] != [moved.replace("9301", "9300")] or not any("9300" in line and line.startswith("error:") for line in theirs[1:]):
        raise AssertionError(("the reference answers otherwise now", theirs))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--all", action="store_true", help="show every difference instead of stopping at the first")
    args = parser.parse_args()
    native, reference = args.native.resolve(), args.reference.resolve()
    failures = refusals = moves = total = 0
    with tempfile.TemporaryDirectory(prefix="femu-busy-") as directory, TABLE.open() as table:
        root = Path(directory)
        (root / "public").mkdir()
        (root / "functions").mkdir()
        (root / "functions/package.json").write_text('{"main":"index.js","engines":{"node":"22"}}')
        (root / "functions/index.js").write_text("")
        (root / "storage.rules").write_text(RULES)
        for row in csv.DictReader(table, delimiter="\t"):
            total += 1
            try:
                seen = compare(native, reference, root, row)
            except AssertionError as error:
                if not args.all:
                    raise
                failures += 1
                print(error)
                continue
            refusals += seen["failed"]
            moves += any("unable to start" in line for line in seen["lines"])
        check_configured_port_is_kept(native, reference, root)
    if not refusals or not moves:
        raise AssertionError("no row reached a refusal or a move")
    print(f"busy ports: {total} starts compared, {refusals} refused, {moves} moved, {failures} differ")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
