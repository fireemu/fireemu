"""RunQuery must resume at every HTTP/2 window boundary and survive a sibling reset."""

import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from conformance import h2_frames as h2
from differential.firestore_batchget_clock import request


ROOT = "projects/demo-query-stream/databases/(default)/documents"


def query(conn, sid, window, cancel=False):
    conn.s.sendall(h2.frame(h2.SETTINGS, 0, 0, struct.pack(">HI", 4, window)))
    block = h2.request_block("/google.firestore.v1.Firestore/RunQuery") + h2.literal("authorization", "Bearer owner")
    message = b"\x0a" + bytes([len(ROOT)]) + ROOT.encode() + b"\x12\x09\x12\x07\x12\x05items"
    wire = b"\0" + struct.pack(">I", len(message)) + message
    conn.s.sendall(h2.headers(sid, block=block) + h2.frame(h2.DATA, h2.END_STREAM, sid, wire))
    body = bytearray()
    while True:
        frame = conn.read(timeout=5)
        assert isinstance(frame, tuple), frame
        kind, flags, stream, data = frame
        assert kind != h2.GOAWAY and not (stream == sid and kind == h2.RST_STREAM), frame
        if stream != sid:
            continue
        if kind == h2.DATA and data:
            assert len(data) <= window
            body.extend(data)
            credit = len(data).to_bytes(4, "big")
            conn.s.sendall(h2.frame(h2.WINDOW_UPDATE, 0, 0, credit))
            if cancel and len(body) > 1024:
                conn.s.sendall(h2.frame(h2.RST_STREAM, 0, sid, struct.pack(">I", 8)))
                return
            conn.s.sendall(h2.frame(h2.WINDOW_UPDATE, 0, sid, credit))
        if flags & h2.END_STREAM:
            break
    pos = 0
    for i in range(129):
        assert body[pos] == 0
        end = pos + 5 + int.from_bytes(body[pos + 1:pos + 5], "big")
        assert f"{ROOT}/items/d{i:03d}".encode() in body[pos + 5:end]
        pos = end
    assert pos == len(body)
    return body


def main():
    with tempfile.TemporaryDirectory() as tmp:
        ready = Path(tmp) / "ready"
        config = Path(tmp) / "fireemu.json"
        config.write_text(json.dumps({"schemaVersion": 1, "daemon": {"clock": "frozen"}}))
        binary = os.getenv("FEMU_QUERY_CLI", Path(__file__).resolve().parents[1] / "build/femu_cli")
        child = subprocess.Popen([binary, "up", "--only", "firestore",
                                  "--project", "demo-query-stream", "--http-port", "0", "--firestore-port",
                                  os.getenv("PORT", "0"), "--ready-file", ready, "--config", config, "--owner-stdin"],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if ready.exists() or child.poll() is not None:
                    break
                time.sleep(.02)
            host = json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
            writes = [{"update": {"name": f"{ROOT}/items/d{i:03d}", "fields": {"v": {"stringValue": "x" * 512}}}}
                      for i in range(129)]
            result = request(host, "/v1/" + ROOT + ":commit", {"writes": writes})
            assert len(result["writeResults"]) == 129
            conn = h2.Conn(int(host.rsplit(":", 1)[1]))
            try:
                conn.handshake()
                expected = query(conn, 1, 65535)
                query(conn, 3, 257, cancel=True)
                assert query(conn, 5, 257) == expected
                print(f"129 frames, {len(expected)} bytes, 257-byte window and cancellation passed")
            finally:
                conn.close()
        finally:
            child.stdin.close()
            child.wait(timeout=10)


if __name__ == "__main__":
    main()
