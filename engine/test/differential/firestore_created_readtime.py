import argparse
import csv
import datetime
import http.client
import json
import pathlib
import subprocess
import struct
import tempfile
import time
import urllib.parse

def varint(value):
    octets = []
    while value >= 128:
        octets.append((value & 127) | 128)
        value >>= 7
    return bytes(octets + [value])


def field(tag, value):
    if isinstance(value, int):
        return varint(tag << 3) + varint(value)
    return varint((tag << 3) | 2) + varint(len(value)) + value


def read_request(seconds):
    database = b"projects/demo-read-time/databases/(default)"
    return field(1, database) + field(2, database + b"/documents/items/one") + field(7, field(1, seconds))


def rpc(host, payload, root):
    raw = subprocess.check_output(["curl", "-sS", "--max-time", "5", "--http2-prior-knowledge", "-D", "-", "-o", root / "body", "-H", "content-type: application/grpc", "-H", "te: trailers", "-H", "authorization: Bearer owner", "--data-binary", "@-", f"http://{host}/google.firestore.v1.Firestore/BatchGetDocuments"], input=struct.pack(">BI", 0, len(payload)) + payload).decode()
    status = {}
    for line in raw.splitlines():
        key, sep, value = line.partition(": ")
        if sep and key == "grpc-status":
            status[key] = value
    assert "grpc-status" in status, raw
    return status

START = 1769932800
PARENT = "/v1/projects/demo-read-time/databases/(default)/documents"
DOC = "projects/demo-read-time/databases/(default)/documents/items/one"


def post(host, path, body, token="owner"):
    conn = http.client.HTTPConnection(host, timeout=10)
    try:
        conn.request("POST", path, json.dumps(body), {"content-type": "application/json", "authorization": f"Bearer {token}"})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def probe(binary, reference, row):
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        ready, config = root / "ready", root / "fireemu.json"
        settings = {"schemaVersion": 1, "profile": row["Profile"], "daemon": {"clockStart": "2026-02-01T08:00:00Z", "clock": "frozen"}}
        created = START - 1 if row["Creation"] == "configured" else START
        if row["Creation"] == "configured":
            settings["firestore"] = {"databaseCreateTime": "2026-02-01T07:59:59Z"}
        config.write_text(json.dumps(settings))
        args = [binary, "up", "--only", "firestore", "--project", "demo-read-time", "--http-port", "0", "--firestore-port", "0", "--ready-file", str(ready), "--config", str(config), "--owner-stdin"]
        if reference:
            args += ["--ui-port", "0", "--eventarc-port", "0"]
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if ready.exists():
                    break
                if child.poll() is not None:
                    raise AssertionError(("startup", child.returncode))
                time.sleep(.02)
            started = json.loads(ready.read_text())
            host = started["environment"]["FIRESTORE_EMULATOR_HOST"]
            control = urllib.parse.urlsplit(started["controlUrl"]).netloc
            if row["First"] == "beforeAdvance":
                assert post(host, PARENT + ":batchGet", {"documents": []})[0] == 200
            assert post(control, "/v1/sessions/default/clock:advance", {"seconds": 2}, started["controlToken"])[0] == 200
            stamp = created + {"before": -1, "equal": 0, "after": 1}[row["Point"]]
            if row["API"] == "grpc":
                status = rpc(host, read_request(stamp), root)
                return status["grpc-status"]
            text = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            status, body = post(host, PARENT + ":batchGet", {"documents": [DOC], "readTime": text})
            if status == 200:
                return [status, body[0]["readTime"]]
            return [status, None]
        finally:
            if child.stdin:
                child.stdin.close()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust", required=True)
    parser.add_argument("--c", required=True)
    args = parser.parse_args()
    with open("verification/pict/firestore-created-readtime.tsv", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    differences = []
    for row in rows:
        print("row", row, flush=True)
        rust = probe(args.rust, True, row)
        c = probe(args.c, False, row)
        if rust != c:
            differences.append((row, rust, c))
    for item in differences:
        print(json.dumps(item))
    print(f"{len(rows)} rows, {len(differences)} differences")
    if differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
