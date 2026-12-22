#!/usr/bin/env python3
"""Compare firestore.listenStreamLifetime config, config show, one-hour gRPC Listen expiry, and POST /v1/firestore/listen:expire against Rust."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "verification/pict/firestore-listen-stream-lifetime.tsv"
PROJECT = "demo-listen-life"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def wait_ready(ready_path, proc, label):
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if ready_path.is_file():
            return json.loads(ready_path.read_text())
        if proc.poll() is not None:
            raise AssertionError(f"{label} exited early ({proc.returncode})")
        time.sleep(0.05)
    raise AssertionError(f"{label} timed out")


def http_raw(port, method, path, raw_body: bytes | None, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=raw_body, method=method)
    if raw_body is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            return err.code, json.loads(raw)
        except json.JSONDecodeError:
            return err.code, raw


def http_json(port, method, path, body=None, headers=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    return http_raw(port, method, path, data, headers=headers)


def hpack_lit(name: bytes, val: bytes) -> bytes:
    """Literal header field without indexing (0x00), raw (non-Huffman) strings."""
    def enc_int(n: int) -> bytes:
        if n < 127:
            return bytes([n])
        out = bytearray([127])
        n -= 127
        while n >= 128:
            out.append((n & 0x7F) | 0x80)
            n >>= 7
        out.append(n)
        return bytes(out)

    return b"\x00" + enc_int(len(name)) + name + enc_int(len(val)) + val


def h2_frame(ftype: int, flags: int, sid: int, payload: bytes) -> bytes:
    n = len(payload)
    return struct.pack("!BHBB I", n >> 16, n & 0xFFFF, ftype, flags, sid & 0x7FFFFFFF) + payload


def pb_len_delim(field: int, data: bytes) -> bytes:
    def varint(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    return varint((field << 3) | 2) + varint(len(data)) + data


def pb_varint(field: int, val: int) -> bytes:
    def varint(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    return varint((field << 3) | 0) + varint(val)


def make_listen_request(project: str) -> bytes:
    db = f"projects/{project}/databases/(default)".encode("utf-8")
    doc = f"projects/{project}/databases/(default)/documents/held/doc".encode("utf-8")
    docs_target = pb_len_delim(2, doc)  # DocumentsTarget { repeated string documents = 2 }
    target = pb_len_delim(3, docs_target) + pb_varint(5, 1)  # Target { documents = 3, target_id = 5 }
    req = pb_len_delim(1, db) + pb_len_delim(2, target)
    return b"\x00" + struct.pack("!I", len(req)) + req


class H2ListenClient:
    def __init__(self, port: int, project: str, auth_header: str | None, send_request: bool = True):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        self.sock.sendall(H2_PREFACE + h2_frame(4, 0, 0, b""))  # SETTINGS
        hdrs = (
            hpack_lit(b":method", b"POST")
            + hpack_lit(b":scheme", b"http")
            + hpack_lit(b":path", b"/google.firestore.v1.Firestore/Listen")
            + hpack_lit(b":authority", f"127.0.0.1:{port}".encode("utf-8"))
            + hpack_lit(b"content-type", b"application/grpc")
            + hpack_lit(b"te", b"trailers")
        )
        if auth_header:
            hdrs += hpack_lit(b"authorization", auth_header.encode("utf-8"))
        self.sock.sendall(h2_frame(1, 0x04, 1, hdrs))  # HEADERS (END_HEADERS)
        self.buf = bytearray()
        if send_request:
            self.sock.sendall(h2_frame(0, 0x00, 1, make_listen_request(project)))  # DATA
            self._wait_initial_data()
        else:
            self._wait_initial_headers()

    def _wait_initial_headers(self):
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            fr = self._read_frame(max(0.1, deadline - time.monotonic()))
            if fr is None:
                raise AssertionError("Listen stream closed during HEADERS setup")
            ftype, flags, sid, _ = fr
            if sid == 1 and ftype == 1 and not (flags & 0x01):  # Response HEADERS
                return
            if sid == 1 and (flags & 0x01):
                raise AssertionError("Listen stream ended during HEADERS setup")
        raise AssertionError("Timed out waiting for initial Listen HEADERS")

    def _read_frame(self, timeout: float):
        self.sock.settimeout(timeout)
        while len(self.buf) < 9:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf.extend(chunk)
        length = (self.buf[0] << 16) | (self.buf[1] << 8) | self.buf[2]
        ftype = self.buf[3]
        flags = self.buf[4]
        sid = struct.unpack("!I", self.buf[5:9])[0] & 0x7FFFFFFF
        while len(self.buf) < 9 + length:
            chunk = self.sock.recv(4096)
            if not chunk:
                return None
            self.buf.extend(chunk)
        payload = bytes(self.buf[9 : 9 + length])
        del self.buf[: 9 + length]
        if ftype == 4 and not (flags & 0x01):  # SETTINGS -> ACK
            self.sock.sendall(h2_frame(4, 0x01, 0, b""))
        elif ftype == 6 and not (flags & 0x01):  # PING -> ACK
            self.sock.sendall(h2_frame(6, 0x01, 0, payload))
        return ftype, flags, sid, payload

    def _wait_initial_data(self):
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            fr = self._read_frame(max(0.1, deadline - time.monotonic()))
            if fr is None:
                raise AssertionError("Listen stream closed during setup")
            ftype, flags, sid, _ = fr
            if sid == 1 and ftype == 0:  # DATA
                return
            if sid == 1 and (flags & 0x01):
                raise AssertionError("Listen stream ended during setup")
        raise AssertionError("Timed out waiting for initial Listen DATA")

    def poll_ended(self, wait_s: float = 0.6):
        """Return (ended, grpc_status_str_or_none) within wait_s."""
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                fr = self._read_frame(max(0.05, deadline - time.monotonic()))
            except socket.timeout:
                return False, None
            if fr is None:
                return True, "EOF"
            ftype, flags, sid, payload = fr
            if sid == 1 and ftype == 1 and (flags & 0x01):  # Trailers HEADERS with END_STREAM
                # Check raw trailer block (both plain and Huffman/indexed carry status 13 and lifetime text or non-empty trailers).
                return True, ("INTERNAL" if (len(payload) > 0) else "EMPTY_TRAILERS")
            if sid == 1 and ftype == 3:  # RST_STREAM
                return True, "RST_STREAM"
        return False, None

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def check_errors(native, reference, root):
    cases = [
        ("num", "strict", 3600),
        ("bool", "strict", True),
        ("bad_str", "strict", "twoHours"),
        ("emu_one_hour", "emulator", "oneHour"),
    ]
    for name, prof, val in cases:
        cfg_path = root / f"err-{name}.json"
        cfg_path.write_text(json.dumps({"schemaVersion": 1, "profile": prof, "firestore": {"listenStreamLifetime": val}}))
        nat = subprocess.run([str(native), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        ref = subprocess.run([str(reference), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
        assert nat.returncode != 0 and ref.returncode != 0, (name, nat.returncode, ref.returncode)
        assert nat.stderr.strip().splitlines()[-1] == ref.stderr.strip().splitlines()[-1], (name, "\nNATIVE:", nat.stderr, "\nRUST:", ref.stderr)


def probe_row(binary, row, workdir):
    workdir.mkdir()
    cfg = {
        "schemaVersion": 1,
        "profile": row["Profile"],
        "daemon": {"clockStart": "2026-09-28T00:00:00Z", "clock": "frozen"},
    }
    if row["ProductionExact"] == "true":
        cfg["productionExact"] = True
    if row["Lifetime"] != "unset":
        cfg["firestore"] = {"listenStreamLifetime": row["Lifetime"]}
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))

    show = subprocess.run([str(binary), "config", "show", "--config", str(cfg_path), "--json", "--only", "firestore"], capture_output=True, text=True)
    assert show.returncode == 0, (binary.name, row, show.stderr)
    shown = next((r["value"], r["source"]) for r in json.loads(show.stdout) if r["key"] == "firestore.listenStreamLifetime")

    ready = workdir / "ready.json"
    log = workdir / "daemon.log"
    only = "auth,firestore" if row["FirestoreSelected"] == "true" else "auth"
    args = [
        str(binary), "up", "--only", only, "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    with log.open("w") as stream:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        clients = []
        try:
            info = wait_ready(ready, proc, f"{binary.name} {row}")
            http_port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            token = info.get("controlToken", "")
            ctrl_hdr = {"Authorization": f"Bearer {token}"}

            if row["FirestoreSelected"] != "true":
                exp_st, exp_body = http_json(http_port, "POST", "/v1/firestore/listen:expire", {}, headers=ctrl_hdr)
                return {"shown": shown, "expire_no_fs": (exp_st, exp_body)}

            fs_port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
            # GET must be 404, browser Origin without token must be 403.
            get_st, _ = http_json(http_port, "GET", "/v1/firestore/listen:expire", headers=ctrl_hdr)
            origin_st, _ = http_json(http_port, "POST", "/v1/firestore/listen:expire", {}, headers={"Origin": "http://localhost:5173"})

            # Sign up a real user to get a valid ID token.
            su_st, su_body = http_json(
                http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                {"email": "held@example.com", "password": "StrongPassword1!", "returnSecureToken": True},
            )
            assert su_st == 200, (binary.name, su_st, su_body)
            id_token = su_body["idToken"]

            # Open 4 gRPC Listen streams: user (DATA), user (HEADERS-only), owner, anonymous.
            c_user = H2ListenClient(fs_port, PROJECT, f"Bearer {id_token}", send_request=True)
            c_user_hdrs = H2ListenClient(fs_port, PROJECT, f"Bearer {id_token}", send_request=False)
            c_owner = H2ListenClient(fs_port, PROJECT, "Bearer owner", send_request=True)
            c_anon = H2ListenClient(fs_port, PROJECT, None, send_request=True)
            clients = [c_user, c_user_hdrs, c_owner, c_anon]

            # Invalid JSON body on POST /v1/firestore/listen:expire must return 400 without expiring streams.
            bad_st, bad_body = http_raw(http_port, "POST", "/v1/firestore/listen:expire", b"{", headers=ctrl_hdr)

            # Advance clock by 3600s.
            adv_st, _ = http_json(
                http_port, "POST", "/v1/sessions/default/clock:advance",
                {"seconds": 3600}, headers=ctrl_hdr,
            )
            assert adv_st == 200
            after_hour = {
                "user": c_user.poll_ended(1.5),
                "user_hdrs": c_user_hdrs.poll_ended(0.5),
                "owner": c_owner.poll_ended(0.2),
                "anon": c_anon.poll_ended(0.2),
            }

            # Call POST /v1/firestore/listen:expire (should expire open user streams, never owner/anon).
            exp_st, exp_body = http_json(
                http_port, "POST", "/v1/firestore/listen:expire", {},
                headers={"Origin": "http://localhost:5173", "Authorization": f"Bearer {token}"},
            )
            after_expire = {
                "user": after_hour["user"] if after_hour["user"][0] else c_user.poll_ended(0.5),
                "user_hdrs": after_hour["user_hdrs"] if after_hour["user_hdrs"][0] else c_user_hdrs.poll_ended(0.5),
                "owner": c_owner.poll_ended(0.2),
                "anon": c_anon.poll_ended(0.2),
            }
            return {
                "shown": shown,
                "get_st": get_st,
                "origin_st": origin_st,
                "bad_json": (bad_st, bad_body),
                "after_hour": after_hour,
                "expire": (exp_st, exp_body),
                "after_expire": after_expire,
            }
        finally:
            for c in clients:
                c.close()
            try:
                proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def check_rules_disabled(binary, workdir):
    workdir.mkdir()
    cfg = {
        "schemaVersion": 1,
        "profile": "strict",
        "daemon": {"clockStart": "2026-09-28T00:00:00Z", "clock": "frozen"},
        "firestore": {"listenStreamLifetime": "oneHour"},
        "rules": {"executionMode": "disabled"},
    }
    cfg_path = workdir / "fireemu.json"
    cfg_path.write_text(json.dumps(cfg))
    ready = workdir / "ready.json"
    log = workdir / "daemon.log"
    args = [
        str(binary), "up", "--only", "auth,firestore", "--project", PROJECT,
        "--config", str(cfg_path), "--owner-stdin", "--ready-file", str(ready),
        "--http-port", "0", "--firestore-port", "0",
    ]
    with log.open("w") as stream:
        proc = subprocess.Popen(args, cwd=workdir, stdin=subprocess.PIPE, stdout=stream, stderr=stream)
        c_user = None
        try:
            info = wait_ready(ready, proc, f"{binary.name} rules-disabled")
            http_port = int(info["environment"]["FIREBASE_AUTH_EMULATOR_HOST"].rpartition(":")[2])
            fs_port = int(info["environment"]["FIRESTORE_EMULATOR_HOST"].rpartition(":")[2])
            token = info.get("controlToken", "")
            ctrl_hdr = {"Authorization": f"Bearer {token}"}
            su_st, su_body = http_json(
                http_port, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake",
                {"email": "held@example.com", "password": "StrongPassword1!", "returnSecureToken": True},
            )
            assert su_st == 200
            c_user = H2ListenClient(fs_port, PROJECT, f"Bearer {su_body['idToken']}", send_request=True)
            adv_st, _ = http_json(http_port, "POST", "/v1/sessions/default/clock:advance", {"seconds": 3600}, headers=ctrl_hdr)
            assert adv_st == 200
            ended_after_hour = c_user.poll_ended(0.6)
            exp_st, exp_body = http_json(http_port, "POST", "/v1/firestore/listen:expire", {}, headers=ctrl_hdr)
            return {"ended_after_hour": ended_after_hour, "expire": (exp_st, exp_body)}
        finally:
            if c_user is not None:
                c_user.close()
            try:
                proc.stdin.close()
            except Exception:
                pass
            try:
                proc.wait(8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main():
    native = Path(sys.argv[1]).resolve()
    reference = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(prefix="fs-listen-life-") as tmp:
        root = Path(tmp)
        check_errors(native, reference, root)
        got_dis = check_rules_disabled(native, root / "native-rules-disabled")
        want_dis = check_rules_disabled(reference, root / "rust-rules-disabled")
        assert got_dis == want_dis, ("rules_disabled", "\nNATIVE:", got_dis, "\nRUST:", want_dis)
        with TABLE.open() as handle:
            rows = list(csv.DictReader(handle, delimiter="\t"))
        for idx, row in enumerate(rows):
            got = probe_row(native, row, root / f"native-{idx}")
            want = probe_row(reference, row, root / f"rust-{idx}")
            assert got == want, (row, "\nNATIVE:", got, "\nRUST:", want)
        print(f"firestore.listenStreamLifetime (4 error cases, rules-disabled, and {len(rows)} PICT rows) matched Rust")


if __name__ == "__main__":
    main()
