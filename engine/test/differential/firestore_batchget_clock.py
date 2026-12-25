import argparse
import csv
import http.client
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.parse

START = "2026-02-01T08:00:00Z"
ROOT = "/v1/projects/demo-batch-clock/databases/(default)/documents"
DOC = "projects/demo-batch-clock/databases/(default)/documents/items/one"


def request(host, path, body, token="owner"):
    conn = http.client.HTTPConnection(host, timeout=10)
    try:
        conn.request("POST", path, json.dumps(body), {"content-type": "application/json", "authorization": f"Bearer {token}"})
        reply = conn.getresponse()
        data = reply.read()
        if reply.status != 200:
            return {"httpError": reply.status, "body": json.loads(data)}
        return json.loads(data)
    finally:
        conn.close()


def probe(binary, reference, row):
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        ready, config = root / "ready", root / "fireemu.json"
        config.write_text(json.dumps({"schemaVersion": 1, "profile": row["Profile"], "daemon": {"clockStart": START, "clock": "frozen"}, "firestore": {"databaseCreateTime": "2026-02-01T07:59:59Z"}}))
        args = [binary, "up", "--only", "firestore", "--project", "demo-batch-clock", "--http-port", "0", "--firestore-port", "0", "--ready-file", str(ready), "--config", str(config), "--owner-stdin"]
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
            write = {"writes": [{"update": {"name": DOC, "fields": {"v": {"integerValue": "1"}}}}]}
            if row["State"] == "found":
                request(host, ROOT + ":commit", write)
            if row["Clock"] == "advance":
                request(control, "/v1/sessions/default/clock:advance", {"seconds": 1}, started["controlToken"])
            body = {"documents": [] if row["State"] == "empty" else [DOC]}
            if row["Selector"] == "readTime":
                body["readTime"] = "2026-02-01T08:00:01Z" if row["Clock"] == "advance" else START
            read = request(host, ROOT + ":batchGet", body)
            write["writes"][0]["update"]["fields"]["v"]["integerValue"] = "2"
            commit = request(host, ROOT + ":commit", write)
            normalized = read if isinstance(read, dict) else [("found" if "found" in item else "missing", item.get("readTime")) for item in read]
            return {"read": normalized, "commit": commit["commitTime"]}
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
    with open("verification/pict/firestore-batchget-clock.tsv", newline="") as f:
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
