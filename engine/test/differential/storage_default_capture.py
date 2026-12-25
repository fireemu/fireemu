"""Compare default snapshots of configured Storage buckets."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile
from urllib.parse import urlsplit

from storage_large_objects import request, wait_ready

PROJECT = "demo-storage-default"
NAMED_PROJECT = PROJECT + "-named"
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/storage-default-capture.tsv"


def check_case(ready, case):
    control = urlsplit(ready["controlUrl"]).netloc
    storage = ready["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
    named_bucket = ("explicit-storage-snapshot" if case["BucketName"] == "Explicit"
                    else f"{NAMED_PROJECT}.appspot.com")
    default_bucket = f"{PROJECT}.appspot.com"
    versioning = case["Setting"] == "Versioning"
    field = "versioning" if versioning else "iamConfiguration"

    def call(host, token, method, path, payload=None):
        body = None if payload is None else json.dumps(payload).encode()
        status, _, raw = request(host, method, path, body, token=token,
                                 extra_headers={"Content-Type": "application/json"})
        return status, json.loads(raw)

    def session(method, suffix, payload=None):
        path = "/v1/sessions" + suffix
        status, body = call(control, ready["controlToken"], method, path, payload)
        assert status == 200, (method, path, status, body)

    def setting(value):
        if versioning:
            return {field: {"enabled": value}}
        return {field: {"uniformBucketLevelAccess": {"enabled": value}}}

    def patch(bucket, enabled):
        status, body = call(storage, "owner", "PATCH", f"/storage/v1/b/{bucket}", setting(enabled))
        assert status == 200, (bucket, status, body)

    def read(bucket):
        status, body = call(storage, "owner", "GET", f"/storage/v1/b/{bucket}?fields={field}")
        if status == 404:
            return [status, body["error"]["errors"][0]["reason"]]
        assert status == 200, (bucket, status, body)
        configuration = body[field]
        if not versioning:
            configuration = configuration["uniformBucketLevelAccess"]
        return [status, configuration["enabled"]]

    session("POST", "", {"name": "named", "project": NAMED_PROJECT, "buckets": [named_bucket]})
    status, body = call(storage, "owner", "POST", "/storage/v1/b", {"name": named_bucket})
    assert status == 200, (named_bucket, status, body)
    for bucket in (default_bucket, named_bucket):
        patch(bucket, True)
        assert read(bucket) == [200, True], bucket

    snapshots = "/default/snapshots"
    session("POST", snapshots, {"name": "configured"})
    patch(default_bucket, False)
    assert read(default_bucket) == [200, False]
    if case["Registration"] == "Deleted":
        session("DELETE", "/named")
        assert read(named_bucket) == [404, "notFound"]
    else:
        patch(named_bucket, False)
        assert read(named_bucket) == [200, False]

    session("POST", snapshots + "/configured:restore", {})
    return {"default": read(default_bucket), "named": read(named_bucket)}


def sample(binary, reference, root, case):
    root.mkdir()
    config, ready, log = (root / name for name in ("config.json", "ready.json", "daemon.log"))
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "appCheck": {"enabled": False}}))
    args = [str(binary), "up", "--config", str(config), "--project", PROJECT, "--only", "storage",
            "--storage-port", "0", "--http-port", "0", "--firestore-port", "0", "--ui-port", "0",
            "--ready-file", str(ready), "--owner-stdin"]
    if reference:
        args += ["--eventarc-port", "0", "--auth-port", "0", "--hub-port", "0", "--logging-port", "0"]
    with log.open("wb") as logs:
        daemon = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=logs, stderr=logs, cwd=root)
        try:
            return check_case(wait_ready(daemon, ready, log), case)
        finally:
            daemon.stdin.close()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.terminate()
                try:
                    daemon.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    parser.add_argument("--native-only", action="store_true")
    args = parser.parse_args()
    if args.reference is None and not args.native_only:
        parser.error("supply the reference binary or use --native-only")
    native = args.native.resolve()
    reference = None if args.native_only else args.reference.resolve()

    failures = []
    with TABLE.open(newline="") as rows:
        for case in csv.DictReader(rows, delimiter="\t"):
            expected = {"default": [200, True],
                        "named": [404, "notFound"] if case["Registration"] == "Deleted" else [200, False]}
            with tempfile.TemporaryDirectory(prefix="femu-storage-default-capture-") as scratch:
                root = Path(scratch)
                if reference is not None:
                    observed = sample(reference, True, root / "rust", case)
                    assert observed == expected, (case, "Rust", expected, observed)
                actual = sample(native, False, root / "c", case)
            print(json.dumps({"case": case, "expected": expected, "native": actual}), flush=True)
            if actual != expected:
                failures.append(case)
    assert not failures, failures


if __name__ == "__main__":
    main()
