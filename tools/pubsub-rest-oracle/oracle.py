#!/usr/bin/env python3
"""Runs a list of Pub/Sub REST cases against a server binary and records the answers.

usage: oracle.py <ref|femu> <binary> <config.json> <cases.json> <out.json>
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def request(port, method, path, headers, body):
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    data = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}", "Content-Type: application/json",
             f"Content-Length: {len(data)}", "Connection: close"]
    for k, v in headers:
        lines.append(f"{k}: {v}")
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + data)
    chunks = []
    while True:
        c = s.recv(65536)
        if not c:
            break
        chunks.append(c)
    s.close()
    raw = b"".join(chunks)
    head, _, rest = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1])
    hdrs = {}
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        hdrs[k.strip().lower().decode()] = v.strip().decode("latin-1")
    if hdrs.get("transfer-encoding", "").lower() == "chunked":
        out = b""
        while True:
            size_line, _, rest = rest.partition(b"\r\n")
            n = int(size_line, 16)
            if n == 0:
                break
            out += rest[:n]
            rest = rest[n + 2:]
        rest = out
    return status, hdrs.get("content-type", ""), rest.decode("utf-8", "replace")


def main():
    kind, binary, config, cases_path, out_path = sys.argv[1:6]
    port = free_port()
    work = tempfile.mkdtemp()
    if kind == "ref":
        cmd = [binary, "up", "--config", config, "--only", "pubsub", "--pubsub-port", str(port), "--ui-port", "0",
               "--hub-port", "0", "--logging-port", "0", "--log-verbosity", "quiet"]
    else:
        cmd = [binary, "up", "--config", config, "--only", "pubsub", "--pubsub-port", str(port), "--ui-port", "0",
               "--hub-port", "0", "--logging-port", "0"]
    proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=open(os.path.join(work, "stderr.txt"), "w"))
    try:
        deadline = time.time() + 60
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if proc.poll() is not None or time.time() > deadline:
                    sys.stderr.write(open(os.path.join(work, "stderr.txt")).read())
                    raise SystemExit("server did not start")
                time.sleep(0.1)
        cases = json.load(open(cases_path))
        results = []
        by_name = {}
        for case in cases:
            method, path, headers, body = case["method"], case["path"], case.get("headers", []), case.get("body", "")
            if body.startswith("${"):
                op, _, ref = body[2:-1].partition(":")
                prior = json.loads(by_name[ref]["body"])
                ids = [m["ackId"] for m in prior.get("receivedMessages", [])]
                body = json.dumps({"ackIds": ids} if op == "ackIds" else {"ackIds": ids, "ackDeadlineSeconds": 0})
            status, ctype, text = request(port, method, path, headers, body)
            results.append({"name": case.get("name", ""), "status": status, "type": ctype, "body": text,
                            "sent": body})
            by_name[case.get("name", "")] = results[-1]
        json.dump(results, open(out_path, "w"), indent=1, ensure_ascii=False)
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    main()
