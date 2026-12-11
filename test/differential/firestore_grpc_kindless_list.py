import argparse
import csv
import http.client
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

project = "demo-kindless"
parent = f"projects/{project}/databases/(default)/documents"
repo_root = Path(__file__).resolve().parents[2]
pict_table = repo_root / "verification/pict/firestore-grpc-kindless-list.tsv"
rule_cases = ("strict-rules", "emulator-rules")

def varint(value):
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7f) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)

def vf(field, value):
    return varint(field << 3) + varint(value & ((1 << 64) - 1))

def lf(field, value):
    if isinstance(value, str):
        value = value.encode()
    return varint((field << 3) | 2) + varint(len(value)) + value

def take_varint(data, at):
    value = 0
    for shift in range(0, 70, 7):
        byte = data[at]
        at += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, at
    raise ValueError("oversized varint")

def fields(data):
    at = 0
    while at < len(data):
        tag, at = take_varint(data, at)
        wire = tag & 7
        if wire == 0:
            result, at = take_varint(data, at)
        elif wire == 2:
            length, at = take_varint(data, at)
            result = data[at:at+length]
            at += length
        elif wire == 1:
            result = data[at:at+8]
            at += 8
        elif wire == 5:
            result = data[at:at+4]
            at += 4
        else:
            raise ValueError(f"unexpected wire {wire}")
        yield tag >> 3, result

def one(data, field):
    return next((value for number, value in fields(data) if number == field), b"")

documents = [
    ("a/top", 4), ("a/top/little/k", 9), ("p/d", 7), ("q/r", 2),
    ("p/d/sub/s1", 3), ("p/d/sub/s2", 2), ("p/d/other/o1", 1),
    ("p/d/sub/s1/deep/inside", 8), ("p/d/sub/ghost/n/d", 6),
    ("p/d2/sub/separate", 6), ("missing/parent/sub/present", 5),
    ("common/parent/a/x", 1), ("common/parent/a-/y", 2),
]

def seed(authority):
    for name, rank in documents:
        conn = http.client.HTTPConnection(authority, timeout=10)
        try:
            data = {"fields": {"rank": {"integerValue": str(rank)}, "label": {"stringValue": name}}}
            conn.request("PATCH", f"/v1/{parent}/{name}", json.dumps(data),
                         {"Content-Type": "application/json", "Authorization": "Bearer owner"})
            res = conn.getresponse()
            response = res.read()
            assert res.status == 200, (authority, res.status, response)
        finally:
            conn.close()

def list_documents(scratch, authority, base, token=b"", owner=True):
    pb = base + (lf(4, token) if token else b"")
    headers = scratch / "headers"
    body = scratch / "body"
    frame = b"\x00" + struct.pack(">I", len(pb)) + pb
    opts = [
        "curl", "-q", "-sS", "--noproxy", "127.0.0.1", "--max-time", "12", "--http2-prior-knowledge", "-D", str(headers),
        "-o", str(body), "-H", "te: trailers", "-H", "content-type: application/grpc",
    ]
    if owner:
        opts += ["-H", "authorization: Bearer owner"]
    opts += ["--data-binary", "@-", f"http://{authority}/google.firestore.v1.Firestore/ListDocuments"]
    subprocess.run(opts, input=frame, check=True)
    response_headers = headers.read_text().lower()
    status = re.findall(r"^grpc-status:\s*(\d+)\s*$", response_headers, re.M)
    assert len(status) == 1, response_headers
    code = int(status[0])
    if code != 0:
        from urllib.parse import unquote
        message = re.findall(r"^grpc-message:\s*(.*)$", headers.read_text(), re.M | re.I)
        return code, unquote(message[0].strip()) if message else "", b""
    framed = body.read_bytes()
    assert len(framed) >= 5 and framed[0] == 0 and int.from_bytes(framed[1:5], "big") == len(framed) - 5
    rows = []
    for number, value in fields(framed[5:]):
        if number == 1:
            name = one(value, 1).decode().removeprefix(parent + "/")
            row_fields = sorted(one(item, 1).decode() for k, item in fields(value) if k == 2)
            rows.append([name, row_fields])
    return code, rows, one(framed[5:], 2)

def cases():
    with pict_table.open() as table:
        return list(csv.DictReader(table, delimiter="\t"))

def run(executable, profile, is_rust, scratch, table, portctl, explicit_rules=False):
    config = scratch / "fireemu.json"
    ready = scratch / "ready.json"
    values = {"schemaVersion": 1, "profile": profile}
    if explicit_rules:
        rules = scratch / "firestore.rules"
        rules.write_text("""
service cloud.firestore {
  match /databases/{database}/documents {
    match /{collection}/{document} {
      allow list: if request.query.limit == 1;
    }
  }
}
""")
        values["rules"] = {"source": str(rules)}
    config.write_text(json.dumps(values))
    firestore_port = "$PORT" if portctl else "0"
    opts = [
        "up", "--config", str(config), "--project", project, "--http-port", "0", "--firestore-port", firestore_port,
        "--storage-port", "0", "--only", "firestore", "--ui-port", "0", "--ready-file", str(ready), "--owner-stdin",
    ]
    if is_rust:
        opts += ["--hub-port", "0", "--logging-port", "0"]
    command = [str(executable), *opts]
    if portctl:
        launcher = (
            "import os,sys; args=[os.environ['PORT'] if arg=='$PORT' else arg for arg in sys.argv[1:]];"
            " os.execv(args[0],args)"
        )
        command = [sys.executable, str(portctl), "run", "--service", "grpc-kindless-list",
                   "--range", "24100-24299", "--random", "--", sys.executable, "-c", launcher, *command]
    with (scratch / "stderr").open("wb") as log:
        proc = subprocess.Popen(command, cwd=scratch, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                stderr=log, start_new_session=True)
        try:
            for _ in range(1200):
                if proc.poll() is not None:
                    raise RuntimeError((profile, str(executable), (scratch / "stderr").read_text()))
                if ready.exists():
                    break
                time.sleep(.01)
            else:
                raise RuntimeError(f"{profile} {executable.name} never published readiness")
            env = json.loads(ready.read_text())["environment"]
            address = env["FIRESTORE_EMULATOR_HOST"]
            host, sep, port = address.rpartition(":")
            if host != "127.0.0.1" or not sep or not port.isdecimal() or not 0 < int(port) < 65536:
                raise RuntimeError(f"Expected a loopback Firestore TCP address, got {address!r}")
            seed(address)
            if explicit_rules:
                request = lf(1, parent)
                status, listed, next_token = list_documents(scratch, address, request + vf(3, 1), owner=False)
                refused, diagnostic, _ = list_documents(scratch, address, request, owner=False)
                return {f"{profile}-rules": [[status, listed, bool(next_token)], [refused, diagnostic]]}
            outcomes = {}
            for index, row in enumerate(table, 1):
                if row["Profile"].lower() != profile:
                    continue
                rel = {"Root": "", "Existing": "/p/d", "Missing": "/missing/parent", "Empty": "/q/r",
                       "Prefix": "/common/parent"}[row["Parent"]]
                request = lf(1, parent + rel)
                if row["Collection"] != "Omitted":
                    request += lf(2, "sub" if row["Collection"] == "Named" else "")
                option = row["Options"]
                if option in {"Page", "FieldPage"}:
                    request += vf(3, 1)
                if option == "NameAsc":
                    request += lf(6, "__name__ asc")
                if option == "NameDesc":
                    request += lf(6, "__name__ desc")
                if option in {"FieldOrder", "FieldPage"}:
                    request += lf(6, "rank desc")
                if option == "ShowMissing":
                    request += vf(12, 1)
                if option == "ShowOrder":
                    request += vf(12, 1) + lf(6, "rank desc")
                if option == "Mask":
                    request += lf(7, lf(1, "rank"))
                pages = []
                token = b""
                for _ in range(20):
                    code, result, token = list_documents(scratch, address, request, token)
                    pages.append([code, result, bool(token)])
                    if token and len(pages) == 1 and row["Parent"] == "Existing" and row["Collection"] != "Named":
                        other_listing = lf(1, parent + rel) + lf(2, "sub")
                        refused, diagnostic, _ = list_documents(scratch, address, other_listing, token)
                        pages[-1].append({"differentCollection": [refused, diagnostic]})
                    if not token:
                        break
                else:
                    raise AssertionError(f"pagination did not terminate: {row}")
                outcomes[str(index)] = pages
            return outcomes
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=3)
            if proc.returncode != 0 or ready.exists():
                raise RuntimeError(f"{executable} did not shut down cleanly: {(scratch / 'stderr').read_text()}")

def compare(executable, is_rust, table, portctl):
    outcomes = {}
    with TemporaryDirectory(prefix="grpc-kindless-list-") as temp:
        for profile in ("strict", "emulator"):
            scratch = Path(temp) / profile
            scratch.mkdir()
            outcomes.update(run(executable, profile, is_rust, scratch, table, portctl))
            rules_scratch = Path(temp) / f"{profile}-rules"
            rules_scratch.mkdir()
            outcomes.update(run(executable, profile, is_rust, rules_scratch, table, portctl, explicit_rules=True))
    return outcomes

def report(table, expected, actual, output):
    results = []
    for index, row in enumerate(table, 1):
        rust, native = expected[str(index)], actual[str(index)]
        results.append({"row": index, **row, "rust": rust, "native": native, "matches": rust == native})
    pict_mismatches = sum(not row["matches"] for row in results)
    for case in rule_cases:
        rust, native = expected[case], actual[case]
        results.append({"row": case, "rust": rust, "native": native, "matches": rust == native})
    for row in results:
        if not row["matches"]:
            print(json.dumps(row, ensure_ascii=False))
    rules_mismatches = sum(not row["matches"] for row in results[len(table):])
    print(f"{pict_mismatches} mismatches across {len(table)} PICT rows, "
          f"{rules_mismatches} across {len(rule_cases)} Rules scenarios.")
    if output is not None:
        output.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n")
    return int(pict_mismatches > 0 or rules_mismatches > 0)

def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare Firestore gRPC lists across child collections.")
    parser.add_argument("--reference", type=Path, required=True, help="Path to the Rust fireemu executable")
    parser.add_argument("--native", type=Path, default=repo_root / "build/femu_cli", help="Path to the C femu_cli executable")
    parser.add_argument("--output", type=Path, help="Write full results to this JSON file")
    parser.add_argument("--portctl", type=Path, help="Reserve the Firestore port using this portctl.py script")
    args = parser.parse_args(argv)
    for binary in (args.reference, args.native):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"not an executable file: {binary}")
    portctl = args.portctl.resolve() if args.portctl else None
    table = cases()
    expected = compare(args.reference.resolve(), True, table, portctl)
    actual = compare(args.native.resolve(), False, table, portctl)
    return report(table, expected, actual, args.output)

if __name__ == "__main__":
    raise SystemExit(main())
