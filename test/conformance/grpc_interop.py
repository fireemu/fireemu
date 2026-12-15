#!/usr/bin/env python3
"""Runs the grpc-go interop client (tools/grpc-interop-go) against the Firestore gRPC listener of the server and of
the Rust reference, then checks each scenario: the status code must be the one the scenario expects, and the code
and the response summary must match the reference's. Exact message differences are tracked per client and scenario.

usage: grpc_interop.py NATIVE_CLI REFERENCE_CLI [CLIENT]   (CLIENT defaults to build/conformance/grpc-interop)
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from h2_frames import start  # noqa: E402  (starts `fireemu up --only firestore` and returns the port)

PROJECT = "demo-h2-frames"


def run(binary, reference, client):
    with tempfile.TemporaryDirectory(prefix="grpc-interop-") as tmp:
        child, port = start(binary, reference, tmp)
        try:
            out = subprocess.run([client, f"127.0.0.1:{port}", PROJECT], capture_output=True, text=True, timeout=300)
        finally:
            child.terminate()
            child.wait(timeout=10)
    if out.returncode != 0:
        sys.exit(f"{client} failed against {binary}: {out.stderr}")
    return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def main():
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    client = sys.argv[3] if len(sys.argv) == 4 else "build/conformance/grpc-interop"
    native = run(sys.argv[1], False, client)
    ref = run(sys.argv[2], True, client)
    if [r["name"] for r in native] != [r["name"] for r in ref]:
        sys.exit("the two runs list different scenarios")
    if len(native) != 15 or len({r["name"] for r in native}) != 15:
        sys.exit("expected 15 distinct scenarios")
    kind = "java" if "java" in Path(client).name else "go"
    known = json.loads(Path(__file__).with_name("grpc_interop_known.json").read_text())[kind]
    failures = 0
    differences = 0
    for n, r in zip(native, ref):
        expected = n["code"] == n["want"]
        same = n["code"] == r["code"] and n.get("summary") == r.get("summary")
        messages = [x.get("message") or "" for x in (n, r)]
        if messages[0] != messages[1]:
            differences += 1
            pin = known.pop(n["name"], {})
            if not pin.get("reason", "").strip() or pin.get("messages") != messages:
                print(f"unexplained message difference {kind}/{n['name']} {json.dumps(messages)}")
                failures += 1
        failures += (not expected) + (not same)
        print(f"{'ok ' if expected else 'BAD'} {'same' if same else 'DIFF'} {n['name']:36} {n['code']:16} "
              f"{json.dumps(n.get('summary'))[:90]}")
        if not same:
            print(f"      reference: {r['code']} {json.dumps(r.get('summary'))[:150]}")
        for side, x in (("native", n), ("reference", r)):
            if x.get("message") and (not expected or not same):
                print(f"      {side} message: {x['message'][:150]}")
    if known:
        print(f"stale message differences {sorted(known)}")
        failures += len(known)
    print(f"{len(native)} scenarios, {differences} message differences, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
