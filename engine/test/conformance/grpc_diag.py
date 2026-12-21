"""Binary unary inputs to the C diagnostic driver and an in-memory tonic server."""
import sys
import csv
import json
import struct
import subprocess
from pathlib import Path

LIMIT = 11 * 1024 * 1024
MODEL = Path("verification/pict/grpc_diag")
TABLE = Path("build/conformance/grpc_diag.tsv")


def frame(flag, declared, received):
    return struct.pack(">BI", flag, declared) + bytes(received)


def cases():
    seeds = MODEL.with_suffix(".seed.tsv")
    model = MODEL.with_suffix(".pict")
    TABLE.write_bytes(subprocess.check_output(["pict", model, f"/e:{seeds}"]))
    subprocess.run(["node", "scripts/pict-check.mjs", model, seeds, TABLE], check=True)
    with TABLE.open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            f = int(row["Flag"])
            body = {"empty": b"", "short": frame(f, 0, 0)[:4], "header": frame(f, 1, 0),
                    "partial": frame(f, 2, 1), "complete": frame(f, 2, 2),
                    "oversized": frame(f, LIMIT + 1, 0)}[row["Payload"]]
            tail = {"none": b"", "extra": frame(0, 0, 0), "invalid": frame(2, 0, 0)}[row["Tail"]]
            enc = row["Encoding"]
            yield {"none": "-", "strange": 'a%?#+"<>{}'}.get(enc, enc), body + tail
    for n in (LIMIT - 1, LIMIT, LIMIT + 1):
        yield "-", frame(0, n, n)
    for n in range(1, 5):
        yield "-", bytes(n)
    for f in (0, 1, 2, 255):
        yield "-", frame(f, 0xffffffff, 0)
    yield "-", frame(0, 0, 0)
    yield "-", frame(0, 0, 0) + frame(0, 1, 0)
    yield "-", frame(0, 0, 0) + frame(0, 2, 1)


def main():
    rows = list(cases())
    data = b"".join(f"{enc} {len(body)}\n".encode() + body for enc, body in rows)
    oracle = subprocess.check_output([sys.argv[1]], input=data)
    actual = subprocess.check_output(["build/conformance/grpc_diag_driver"], input=data)
    if len(rows) != len(oracle.splitlines()) or len(rows) != len(actual.splitlines()):
        raise SystemExit("missing or extra diagnostic rows")
    for i, ((enc, body), raw, line) in enumerate(zip(rows, oracle.splitlines(), actual.splitlines())):
        code, message, wire, norm_code, norm_message, norm_wire, fields = line.decode().split("\t")
        count = 0
        while True:
            flag = body[0] if body else 0
            length = int.from_bytes(body[1:5], "big") if len(body) >= 5 else 0
            if enc not in ("-", "identity") or flag or length > LIMIT or len(body) < length + 5:
                break
            count += 1
            if len(body) == length + 5:
                break
            body = body[length + 5:]
        expected = [min(len(body), 5), flag, length, max(0, len(body) - 5), count]
        if list(map(int, fields.split(","))) != expected:
            raise SystemExit(f"row {i} incorrect diagnostic fields {fields} vs {expected}")
        observed = [int(code), message, wire, int(norm_code), norm_message, norm_wire]
        if observed != json.loads(raw):
            raise SystemExit(f"row {i} {enc} {len(body)} bytes {body[:12].hex()}: C {observed}, tonic {raw}")
    print(f"gRPC: {len(rows)} unary bodies, 0 raw or normalized status/message/encoding differences")


if __name__ == "__main__":
    main()
