"""Compare Firestore Listen capacity and terminal delivery on gRPC and CI=1 WebChannel."""
import argparse
from contextlib import closing
import csv
import http.client
import json
import random
import struct
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlencode

from firestore_grpc_kindless_list import fields, lf, one, take_varint, vf
from firestore_webchannel_document import (
    CHANNEL, DATABASE, DOCUMENT, Subscription, add_target, boundary, daemon, request, set_value, target_change,
)

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/wc-target-capacity.tsv"
LIMIT_MESSAGE = "this Listen stream already holds 1000 targets"
LIMIT_ERROR = {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": LIMIT_MESSAGE}


def scenario(row):
    if row["Sequence"] == "assign":
        return [add_target(0) for _ in range(65)] + [{"removeTarget": 3}, add_target(0)], 65
    size = 65 if row["Sequence"] == "grow" else 1000
    ids = list(range(1, size + 1))
    if row["Order"] == "shuffled":
        random.Random(793).shuffle(ids)
    requests = [add_target(i) for i in ids]
    if row["Sequence"] != "overflow":
        duplicate = ids[0] if row["Sequence"] == "full" else ids[-1]
        requests.append(add_target(duplicate, DOCUMENT + "-other"))
    if row["Sequence"] == "full":
        # Exercise the final slot, then remove its now-absent ID before filling the table again.
        requests.extend([{"removeTarget": ids[-1]}, {"removeTarget": ids[-1]}, add_target(ids[-1])])
    if row["Sequence"] in ("reuse", "grow"):
        requests.extend([{"removeTarget": ids[0]}, add_target(size + 1)])
    if row["Sequence"] in ("reuse", "overflow"):
        requests.extend([add_target(size + (2 if row["Sequence"] == "reuse" else 1)),
                         {"removeTarget": ids[1]}])
    return requests, size


def expected(requests):
    active = set()
    events = []
    for item in requests:
        if "removeTarget" in item:
            target_id = item["removeTarget"]
            if target_id in active:
                active.remove(target_id)
                events.append(("REMOVE", target_id))
            continue
        target_id = item["addTarget"]["targetId"]
        if target_id == 0:
            target_id = next(i for i in range(1, len(active) + 2) if i not in active)
        if target_id in active:
            events.append(("REMOVE", target_id, 6, f"Target ID already exists: {target_id}"))
        elif len(active) == 1000:
            return events, (8, LIMIT_MESSAGE)
        else:
            active.add(target_id)
            events.extend([("ADD", target_id), ("CURRENT", target_id), ("NO_CHANGE", 0)])
    return events, (0, "")


def batch(channel, requests):
    form = {"count": len(requests), "ofs": channel.offset}
    for index, item in enumerate(requests):
        form[f"req{index}___data__"] = json.dumps(item, separators=(",", ":"))
    params = urlencode({"SID": channel.sid, "RID": channel.offset + 1, "AID": channel.aid, "VER": 8})
    status, _, body = request(channel.host, "POST", CHANNEL + "?" + params, urlencode(form),
                              content_type="application/x-www-form-urlencoded")
    assert status == 200, (status, body)
    channel.offset += len(requests)


def webchannel(host, requests, size, refresh):
    channel = Subscription(host, requests[0])
    rows = channel.until(lambda r: len(r) >= 3 or any("error" in x for x in r))
    for first in range(1, size - 1, 32):
        group = requests[first:min(first + 32, size - 1)]
        batch(channel, group)
        delivered = channel.until(lambda r: len(r) >= len(group) * 3 or any("error" in x for x in r))
        assert len(delivered) == len(group) * 3 and boundary(delivered[-1]), (first, delivered[-2:])
        rows.extend(delivered)

    # Keep the final successful operations and the terminal status outstanding together.
    batch(channel, requests[size - 1:])
    events, status = expected(requests)
    rows.extend(channel.until(lambda r: len(rows) + len(r) >= len(events) + int(bool(status[0]))
                              or any("error" in x for x in r)))
    if status[0]:
        terminal = rows.pop()
        assert terminal == {"error": LIMIT_ERROR}, terminal
        channel.aid -= 1
        assert channel.poll() == [terminal]
        assert not channel.poll()
    actual = []
    for row in rows:
        assert "targetChange" in row, row
        kind, ids = target_change(row)
        cause = row["targetChange"].get("cause")
        event = (kind, *ids) if ids else (kind, 0)
        if cause:
            event += (cause["code"], cause["message"])
        actual.append(event)
    if refresh:
        set_value(host, 7)
        changed = channel.until(lambda messages: any(boundary(x) or "error" in x for x in messages))
        assert len(changed) == size + 1 and boundary(changed[-1]), (len(changed), changed[-1])
        for target_id, message in enumerate(changed[:-1], start=1):
            change = message["documentChange"]
            assert change["targetIds"] == [target_id] and change["document"]["name"] == DOCUMENT, change
            assert change["document"]["fields"]["n"] == {"integerValue": "7"}, change
    return actual, status


def encode_request(item):
    if "removeTarget" in item:
        return vf(3, item["removeTarget"])
    target = item["addTarget"]
    body = b""
    if "documents" in target:
        name, = target["documents"]["documents"]
        body += lf(3, lf(2, name))
    if "targetId" in target:
        body += vf(5, target["targetId"])
    return lf(2, body)


def grpc(host, requests):
    body = bytearray()
    for item in requests:
        message = (b"" if body else lf(1, DATABASE)) + encode_request(item)
        body += struct.pack(">BI", 0, len(message)) + message
    with tempfile.TemporaryDirectory() as tmp:
        headers = Path(tmp) / "headers"
        argv = ["curl", "-q", "--noproxy", "*", "--silent", "--show-error", "--max-time", "15",
                "--http2-prior-knowledge", "-D", str(headers), "-H", "te: trailers",
                "-H", "content-type: application/grpc", "-H", "authorization: Bearer owner",
                "--data-binary", "@-", f"http://{host}/google.firestore.v1.Firestore/Listen"]
        reply = subprocess.run(argv, input=body, capture_output=True, check=True).stdout
        trailers = {key.lower(): value.strip() for key, value in
                    (line.split(":", 1) for line in headers.read_text().splitlines() if ":" in line)}
    at = 0
    events = []
    while at < len(reply):
        compressed, length = struct.unpack_from(">BI", reply, at)
        at += 5
        assert not compressed and at + length <= len(reply)
        (tag, change), = fields(reply[at:at + length])
        assert tag == 2, tag
        at += length
        kind = ("NO_CHANGE", "ADD", "REMOVE", "CURRENT")[one(change, 1) or 0]
        ids = [value for tag, value in fields(change) if tag == 2]
        assert len(ids) <= 1, ids
        target_id = ids[0] if ids else 0
        if isinstance(target_id, bytes):
            raw = target_id
            target_id, consumed = take_varint(raw, 0)
            assert consumed == len(raw)
        cause = one(change, 3)
        events.append((kind, target_id, one(cause, 1), one(cause, 2).decode()) if cause else (kind, target_id))
    return events, (int(trailers["grpc-status"]), unquote(trailers.get("grpc-message", "")))


def exercise(binary, reference, row):
    requests, size = scenario(row)
    with daemon(binary, row["Profile"], reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        if row["Transport"] == "webchannel":
            with closing(http.client.HTTPConnection(host, timeout=5)) as connection:
                actual = webchannel(connection, requests, size, row["Sequence"] == "full")
        else:
            actual = grpc(host, requests)
    events, status = expected(requests)
    assert status == actual[1], (row, status, actual[1])
    assert len(events) == len(actual[0]), (row, len(events), len(actual[0]))
    for index, (want, got) in enumerate(zip(events, actual[0])):
        assert want == got, (row, index, want, got)
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    args = parser.parse_args()
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            actual = exercise(args.native.resolve(), False, row)
            if args.reference is not None:
                reference = exercise(args.reference.resolve(), True, row)
                assert actual == reference, row
            print(" ".join(row.values()))


if __name__ == "__main__":
    main()
