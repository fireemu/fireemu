"""Exercise the strict CLI with a low soft limit and with a hard descriptor ceiling."""

import http.client
import json
import pathlib
import os
import resource
import socket
import subprocess
import tempfile
import time
import urllib.parse

from differential.firestore_batchget_clock import request
from conformance import h2_frames as h2

CLI = pathlib.Path(__file__).resolve().parents[1] / "build/femu_cli"
REQUEST = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"


def response(sock):
    reply = http.client.HTTPResponse(sock)
    reply.begin()
    reply.read()
    assert not reply.will_close and reply.status < 500, reply.status


def sustained_h2(port):
    conn = h2.Conn(port)
    sent = received = granted = pending = 0
    try:
        conn.handshake()
        block = b"".join(h2.literal(key, value) for key, value in [
            (":method", "POST"), (":scheme", "http"), (":authority", "localhost"),
            (":path", "/v1/projects/demo-pressure/databases/(default)/documents:batchGet"),
            ("content-type", "application/json"), ("authorization", "Bearer owner")])
        payload = b'{"documents":["projects/demo-pressure/databases/(default)/documents/items/absent"]}' + b" " * 1000
        for sid in range(1, 4096, 2):
            assert sent + len(payload) <= 65535 + granted
            conn.s.sendall(h2.headers(sid, block=block) + h2.frame(h2.DATA, h2.END_STREAM, sid, payload))
            sent += len(payload)
            body = bytearray()
            while True:
                frame = conn.read()
                assert isinstance(frame, tuple), (sid, frame)
                kind, flags, stream, data = frame
                assert kind not in (h2.GOAWAY, h2.RST_STREAM), frame
                if kind == h2.WINDOW_UPDATE and stream == 0:
                    granted += int.from_bytes(data, "big")
                if kind == h2.DATA:
                    body.extend(data)
                    received += len(data)
                    pending += len(data)
                    if pending >= 32768:
                        conn.s.sendall(h2.frame(h2.WINDOW_UPDATE, 0, 0, pending.to_bytes(4, "big")))
                        pending = 0
                if stream == sid and kind in (h2.DATA, h2.HEADERS) and flags & h2.END_STREAM:
                    break
            assert "missing" in json.loads(body)[0], body
        assert received > 65535 and granted > 65535
        print("HTTP/2 bytes", sent, received)
    finally:
        conn.close()


def abandoned_transactions(started, host):
    path = "/v1/projects/demo-pressure/databases/(default)/documents:beginTransaction"
    control = urllib.parse.urlsplit(started["controlUrl"]).netloc
    for cycle in range(2):
        for i in range(256):
            kind = "readOnly" if i % 2 else "readWrite"
            reply = request(host, path, {"options": {kind: {}}})
            assert "transaction" in reply, (cycle, i, reply)
        assert "too many active transactions" in str(request(host, path, {}))
        request(control, "/v1/sessions/default/clock:advance", {"seconds": 121}, started["controlToken"])
    print("Two full transaction pools expired")


def exercise(capped, partial, count):
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp, "ready")
        config = pathlib.Path(tmp, "config.json")
        config.write_text('{"schemaVersion":1,"profile":"strict"}')
        limit = 256 if capped else 2048
        child = subprocess.Popen(
            [CLI, "up", "--config", config, "--only", "firestore", "--project", "demo-pressure",
             "--firestore-port", "0", "--http-port", "0", "--hub-port", "0", "--logging-port", "0",
             "--ready-file", ready, "--owner-stdin"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, cwd=tmp,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (256, limit)))
        clients = []
        try:
            deadline = time.monotonic() + 5
            while not ready.exists():
                assert child.poll() is None and time.monotonic() < deadline
                time.sleep(.01)
            host = json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
            if not capped and not partial and count == 320:
                abandoned_transactions(json.loads(ready.read_text()), host)
            address = ("127.0.0.1", int(host.rsplit(":", 1)[1]))
            if not capped and not partial and count == 320:
                sustained_h2(address[1])
            for _ in range(count):
                sock = socket.create_connection(address, timeout=3)
                clients.append(sock)
                sock.sendall(REQUEST[:-2] if partial else REQUEST)
                if not partial:
                    response(sock)
            if partial:
                # Leave a readable listener with no reclaimable connection.
                time.sleep(1)
                for sock in clients:
                    sock.sendall(b"\r\n")
                    response(sock)
                    sock.close()
            else:
                if capped or count > 1024:
                    assert clients[0].recv(1) == b""
                live = clients[-32:] if capped or count > 1024 else clients
                duration = float(os.environ.get("FEMU_PRESSURE_SECONDS", "0")) if count == 320 else 0
                until = time.monotonic() + duration
                rounds = 0
                while True:
                    for sock in live:
                        sock.sendall(REQUEST)
                    for sock in live:
                        response(sock)
                    rounds += 1
                    if time.monotonic() >= until:
                        break
                    time.sleep(.05)
                print("Repeated requests", rounds * len(live))
            with socket.create_connection(address, timeout=3) as probe:
                probe.sendall(REQUEST)
                response(probe)
        finally:
            for sock in clients:
                sock.close()
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
        assert child.returncode == 0
        print(limit, partial, count, "OK")


if __name__ == "__main__":
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 1536:
        resource.setrlimit(resource.RLIMIT_NOFILE, (1536, hard))
    for case in [(False, False, 320), (True, False, 400), (True, True, 320), (False, True, 400), (False, False, 1100)]:
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        exercise(*case)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        print("CPU seconds", cpu)
        if case[0] and case[1]:
            assert cpu < .6
