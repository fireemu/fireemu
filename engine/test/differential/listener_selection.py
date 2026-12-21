"""Compare actual listener reservation, publication and release for selected products."""
import csv
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET, launch_command

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/listener-selection.tsv"
PRODUCTS = {"auth": "FIREBASE_AUTH_EMULATOR_HOST", "firestore": "FIRESTORE_EMULATOR_HOST",
            "storage": "FIREBASE_STORAGE_EMULATOR_HOST"}


def observe(binary, reference, row):
    selected = set(PRODUCTS) if row["Only"] == "all" else set(row["Only"].split("_"))
    collision = row["Collision"]
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        reservation.listen()
        reserved = reservation.getsockname()[1]
        root = Path(tmp)
        cfg, ready = root / "config.json", root / "ready.json"
        args = launch_command(binary, cfg, ready, reference)
        for key in ("--auth-port", "--http-port", "--storage-port", "--firestore-port", "--only"):
            if key in args:
                index = args.index(key)
                del args[index:index + 2]
        if row["Only"] != "all":
            args += ["--only", ",".join(sorted(selected))]
        ports = {"auth": 0, "firestore": 0}
        if row["Storage"] == "auto":
            ports["storage"] = 0
        if collision.endswith("_storage"):
            ports[collision.split("_")[0]] = 9199
        elif collision == "auth_firestore":
            ports["auth"] = ports["firestore"] = reserved
            reservation.close()
        elif collision.startswith("busy_"):
            ports[collision.split("_")[1]] = reserved
        cfg.write_text(json.dumps({"schemaVersion": 1, "profile": "emulator", "appCheck": {"enabled": False}}))
        if row["Source"] == "firebase":
            project = root / "firebase.json"
            project.write_text(json.dumps({"emulators": {k: {"port": v} for k, v in ports.items()}}))
            args += ["--firebase-json", project]
        else:
            for product, port in ports.items():
                args += ["--http-port" if product == "auth" else f"--{product}-port", str(port)]
        with (root / "log").open("wb") as output:
            child = subprocess.Popen(args, cwd=root, stdin=subprocess.PIPE, stdout=output, stderr=output)
            try:
                deadline = time.monotonic() + 15
                while not ready.is_file():
                    if child.poll() is not None:
                        if child.returncode <= 0 or b'Sanitizer' in (root / 'log').read_bytes():
                            raise AssertionError("Expected a clean startup rejection")
                        return "refused"
                    if time.monotonic() >= deadline:
                        raise AssertionError((binary, row))
                    time.sleep(.01)
                info = json.loads(ready.read_text())
                control = urlsplit(info["controlUrl"])
                env = info["environment"]
                active = {k for k, host in PRODUCTS.items() if host in env}
                if active != selected:
                    return "wrong products " + ",".join(sorted(active))
                if env.get("FIREBASE_FIRESTORE_EMULATOR_ADDRESS") != env.get("FIRESTORE_EMULATOR_HOST"):
                    return "wrong Firestore alias"
                if "auth" in selected and env[PRODUCTS["auth"]] != control.netloc:
                    return "wrong Auth port"
                live = {control.netloc}
                for product in active:
                    address = env[PRODUCTS[product]]
                    if product != "auth" and address in live:
                        return "unexpected shared listener"
                    live.add(address)
                    expected = ports.get(product, 9199)
                    if expected and address != f"127.0.0.1:{expected}":
                        return "wrong configured port"
                for address in live:
                    host, port = address.split(":")
                    assert host == "127.0.0.1" and int(port) > 0
                    with socket.create_connection((host, int(port)), timeout=3):
                        pass
                if "storage" in active:
                    status, _, body = request(env[PRODUCTS["storage"]], "GET", f"/storage/v1/b/{BUCKET}")
                    assert status == 200 and json.loads(body)["name"] == BUCKET
                return "listening"
            finally:
                child.stdin.close()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    raise
                if child.returncode == 0:
                    if ready.exists():
                        raise AssertionError("Unexpected ready file")
                if ports.get("storage", 9199) == 9199:
                    with socket.socket() as check:
                        check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        check.bind(("127.0.0.1", 9199))


def main(native, reference):
    with TABLE.open() as data:
        rows = list(csv.DictReader(data, delimiter="\t"))
    errors = []
    for row in rows:
        selected = set(PRODUCTS) if row["Only"] == "all" else set(row["Only"].split("_"))
        conflict = set(row["Collision"].split("_")) - {"busy"}
        expected = "refused" if conflict <= selected else "listening"
        rust = observe(reference, True, row)
        assert rust == expected, (row, rust, expected)
        actual = observe(native, False, row)
        if actual != rust:
            errors.append((row, actual, rust))
    assert not errors, (len(errors), errors[:4])
    print(f"{len(rows)} listener selections match, including excluded and conflicting ports")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
