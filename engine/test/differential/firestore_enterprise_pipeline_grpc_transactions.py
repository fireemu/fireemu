"""Exercise pipeline selection, frame boundaries and token reuse on one live gRPC endpoint."""

import csv
import hashlib
from pathlib import Path
import struct
import subprocess
import urllib.parse


def compare(host, tmp, profile, large, field, varint, stage, fields):
    db = field(1, b"projects/demo-pipeline/databases/(default)")
    headers = Path(tmp) / "headers"
    body = Path(tmp) / "body"

    def rpc(method, data):
        subprocess.run(["curl", "-sS", "--http2-prior-knowledge", "--max-time", "10", "-D", str(headers), "-o", str(body),
                        "-H", "content-type: application/grpc", "-H", "te: trailers", "-H", "Authorization: Bearer owner",
                        "--data-binary", "@-", "http://" + host + "/google.firestore.v1.Firestore/" + method],
                       input=struct.pack(">BI", 0, len(data)) + data, check=True)
        trailers = {k.lower(): v.strip() for k, _, v in (line.partition(":") for line in headers.read_text().splitlines())}
        raw = body.read_bytes()
        frames = []
        while raw:
            compression, length = struct.unpack(">BI", raw[:5])
            assert compression == 0 and length <= len(raw) - 5
            frames.append(raw[5:5 + length])
            raw = raw[5 + length:]
        return int(trailers["grpc-status"]), urllib.parse.unquote(trailers.get("grpc-message", "")), frames

    table = Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-grpc-transactions.tsv"
    results = {}
    with table.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            if row["Profile"] != profile or (row["Source"] == "large") != large:
                continue
            source = b"/missing" if row["Source"] == "missing" else b"/items"
            pipeline = db + field(2, field(1, field(1, stage("collection", [field(5, source)]))))
            kind = row["Selector"]
            auto = row["Commit"] == "auto"
            stamp = b"\x08" + varint({"past": 1700000000, "future": 1900000000}.get(kind, 1788004860))
            token = None
            if kind.startswith(("new", "existing")):
                mode = (field(2, field(2, stamp)) if kind.endswith("Old") else field(2, b"") if kind.endswith("RO")
                        else field(3, b"") if kind.endswith("RW") else b"")
                if kind.startswith("existing"):
                    code, msg, opened = rpc("BeginTransaction", db + field(2, mode))
                    assert code == 0 and len(opened) == 1, (row, code, msg)
                    token = dict(fields(opened[0]))[1]
                    selector = field(5, token)
                else:
                    selector = field(6, mode)
            elif kind in ("invalid", "empty"):
                selector = field(5, b"\x01" if kind == "invalid" else b"")
            else:
                selector = b"" if kind == "none" else field(7, stamp)
            code, msg, frames = rpc("ExecutePipeline", pipeline + selector + (b"\x48\x01" if auto else b""))
            if code == 0 and kind.startswith("new") and not auto:
                token = dict(fields(frames[0]))[1]
                assert token and frames[0].startswith(field(1, token))
                frames[0] = field(1, b"token") + frames[0][len(field(1, token)):]
            # Keep frame lengths and compare every byte except the server-specific opaque token.
            def digest(messages):
                return [(len(m), hashlib.sha256(m).hexdigest()) for m in messages]
            answer = [code, msg, digest(frames)]
            if token:
                for method, req in (("ExecutePipeline", pipeline + field(5, token)), ("Rollback", db + field(2, token)),
                                    ("ExecutePipeline", pipeline + field(5, token))):
                    status, text, messages = rpc(method, req)
                    answer.append((status, text, digest(messages)))
            results["_".join(row.values())] = answer
    if not large:
        for name, seconds in (("past", 1700000000), ("future", 1900000000)):
            stamp = b"\x08" + varint(seconds)
            pipeline = field(2, field(1, field(1, stage("collection", [field(5, b"/items")]))))
            results[profile + "_new_" + name] = rpc("ExecutePipeline", db + pipeline + field(6, field(2, field(2, stamp))))
        missing = field(1, b"projects/demo-pipeline/databases/missing")
        results[profile + "_missing_valid"] = rpc("ExecutePipeline", missing + pipeline)
        results[profile + "_missing_empty"] = rpc("ExecutePipeline", missing + field(2, field(1, b"")))
        results[profile + "_missing_read_time_autocommit"] = rpc(
            "ExecutePipeline", missing + pipeline + field(7, b"\x08" + varint(1788004860)) + b"\x48\x01"
        )
        results[profile + "_empty_read_time_autocommit"] = rpc(
            "ExecutePipeline", db + field(2, field(1, b"")) + field(7, b"\x08" + varint(1788004860)) + b"\x48\x01"
        )
    return results
