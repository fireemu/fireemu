"""Compare Firestore responses for the fixed proto decoder corpus.

Target files: the Firestore service and protobuf reader.
Coverage axes: carrier and wire fixture. Exercise every applicable pair
including valid and mismatched nested groups. TargetChange is response-only.
PICT and TLA+ are inapplicable to this static two-axis decoder comparison.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import unquote

from hpack import Decoder
import h2_frames as h


def field(n, data):
    size = len(data)
    length = bytes([size]) if size < 128 else bytes([128 | size % 128, size >> 7])
    return bytes([8*n + 2]) + length + data


def cases():
    db = f"projects/{h.PROJECT_ID}/databases/(default)".encode()
    name = db + b"/documents/c/d"
    database = field(1, db)
    document = field(1, name)

    def commit(write):
        return "Commit", database + field(2, write)

    def value(v):
        entry = field(1, b"x") + field(2, v)
        return commit(field(1, document + field(2, entry)))

    result = {}
    for label, group in [("empty", "fb01fc01"), ("field", "fb010801fc01"),
                         ("nested", "fb010b0cfc01"), ("mismatch", "fb010b14fc01")]:
        g = bytes.fromhex(group)
        for carrier, request in {
            "Value": value(b"\x10\x01" + g),
            "Document": commit(field(1, document + g)),
            "Write": commit(field(2, name) + g),
            "GetDocument": ("GetDocument", document + g),
            "RunQuery": ("RunQuery", field(1, db + b"/documents") + g),
            "Commit": ("Commit", database + field(2, field(2, name)) + g),
            "BatchGetDocuments": ("BatchGetDocuments", database + field(2, name) + g),
        }.items():
            result[f"group-{carrier}-{label}"] = request
    result["empty-value"] = value(b"")
    result["oneof"] = commit(field(2, b"a") + field(5, name))
    result["utf8-Write"] = commit(field(2, b"\xff"))
    for method in ["GetDocument", "RunQuery", "Commit", "BatchGetDocuments"]:
        result["utf8-" + method] = (method, database + field(2, b"\xff")
                                    if method == "BatchGetDocuments" else field(1, b"\xff"))
    v = b"\x10\x01"
    for depth in range(1, 52):
        v = field(9, field(1, v))
        if depth in (21, 49, 50, 51):
            result[f"depth-{depth}"] = value(v)
    return result


def rpc(port, method, data):
    c = h.Conn(port)
    try:
        c.handshake()
        path = "/google.firestore.v1.Firestore/" + method
        c.send(h.headers(1, block=h.request_block(path)) +
               h.frame(h.DATA, h.END_STREAM, 1, b"\0" + len(data).to_bytes(4, "big") + data))
        decoder = Decoder()
        metadata = {}
        body = b""
        while True:
            response = c.read()
            if not isinstance(response, tuple):
                raise RuntimeError(response)
            kind, flags, stream, payload = response
            if stream != 1:
                continue
            if kind == h.HEADERS:
                metadata.update(decoder.decode(payload))
            elif kind == h.DATA:
                body += payload
            else:
                raise RuntimeError(response)
            if flags & h.END_STREAM:
                return metadata["grpc-status"], unquote(metadata.get("grpc-message", "")), body.hex()
    finally:
        c.s.close()


def run(binary, reference, tests):
    with tempfile.TemporaryDirectory() as tmp:
        # Own the child before waiting for readiness so startup failures also reap it.
        ready = Path(tmp) / "ready"
        config = Path(tmp) / "fireemu.json"
        config.write_text('{"schemaVersion": 1}\n')
        args = [binary, "up", "--only", "firestore", "--project", h.PROJECT_ID,
                "--http-port", "0", "--firestore-port", "0", "--ready-file", ready, "--config", config]
        if reference:
            args.extend(["--ui-port", "0", "--eventarc-port", "0"])
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 8
            while not ready.exists() or not ready.stat().st_size:
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{binary} failed to start")
                time.sleep(0.02)
            host = json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
            port = int(host.rsplit(":", 1)[1])
            return {key: rpc(port, *args) for key, args in tests.items()}
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def main():
    tests = cases()
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", choices=tests)
    args = parser.parse_args()
    if args.only:
        tests = {args.only: tests[args.only]}
    root = Path(subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], text=True).strip()).parent
    ref = Path(os.getenv("FEMU_PROTO_REFERENCE", root / "docs.local/handoff/codex-takeover/ref-0793/reference"))
    actual = run("./build/femu_cli", False, tests)
    expected = run(ref / "target/release/fireemu", True, tests)
    for key in tests:
        if actual[key] != expected[key]:
            print(key, "C", actual[key], "reference", expected[key])
        else:
            print(key, "OK", actual[key][0])
    print(f"{len(tests)} cases, {sum(actual[k] != expected[k] for k in tests)} differences")
    return int(actual != expected)


if __name__ == "__main__":
    raise SystemExit(main())
