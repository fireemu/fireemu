"""Compare Firestore frozen-clock read floor, replay visibility, and transaction isolation against Rust."""
import argparse
import base64
import csv
import http.client
import json
import pathlib
import random
import struct
import subprocess
import tempfile
import time
import urllib.parse

TABLE = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/firestore-read-floor.tsv"
LISTEN_MJS = pathlib.Path(__file__).resolve().with_name("firestore_listen_filter.mjs")

START = "2026-02-01T08:00:00Z"
FROZEN = "2026-02-01T08:00:01Z"
DB_CREATE = "2026-02-01T07:59:59Z"
PROJECT = "demo-read-floor"
DATABASE = f"projects/{PROJECT}/databases/(default)"
PARENT = f"{DATABASE}/documents"
REST_ROOT = f"/v1/{PARENT}"
SEED_DOC = f"{PARENT}/items/seed"
PROBE_DOC = f"{PARENT}/other/probe"
PROBE2_DOC = f"{PARENT}/other/probe2"

# Known differences (key -> reason). Every entry must actually occur; unexpected differences fail.
KNOWN_DIFFERENCES = {}


def varint(value):
    octets = []
    while value >= 128:
        octets.append((value & 127) | 128)
        value >>= 7
    return bytes(octets + [value])


def pb_field(number, value):
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    if isinstance(value, str):
        value = value.encode("utf-8")
    return varint((number << 3) | 2) + varint(len(value)) + value


def decode_varint(data, pos):
    shift = 0
    result = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7


def decode_pb_fields(data):
    pos = 0
    out = []
    while pos < len(data):
        tag, pos = decode_varint(data, pos)
        number = tag >> 3
        wire = tag & 7
        if wire == 0:
            val, pos = decode_varint(data, pos)
            out.append((number, val))
        elif wire == 2:
            length, pos = decode_varint(data, pos)
            out.append((number, data[pos:pos + length]))
            pos += length
        elif wire == 1:
            out.append((number, data[pos:pos + 8]))
            pos += 8
        elif wire == 5:
            out.append((number, data[pos:pos + 4]))
            pos += 4
        else:
            raise AssertionError(f"Unsupported wire type {wire}")
    return out


def unpack_grpc_frames(raw):
    pos = 0
    frames = []
    while pos < len(raw):
        assert pos + 5 <= len(raw), len(raw)
        flag, length = struct.unpack(">BI", raw[pos:pos + 5])
        assert flag == 0, flag
        pos += 5
        frames.append(raw[pos:pos + length])
        pos += length
    return frames


def rest_request(host, method, path, body=None, token="owner"):
    conn = http.client.HTTPConnection(host, timeout=8)
    try:
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        conn.request(method, path, payload, headers)
        reply = conn.getresponse()
        data = reply.read()
        parsed = json.loads(data) if data else None
        return reply.status, parsed
    finally:
        conn.close()


def grpc_call(host, method, payload, tmpdir):
    bodyfile = pathlib.Path(tmpdir) / "grpc_body"
    frame = struct.pack(">BI", 0, len(payload)) + payload
    raw = subprocess.check_output(
        ["curl", "-sS", "--max-time", "6", "--http2-prior-knowledge", "-D", "-", "-o", str(bodyfile),
         "-H", "content-type: application/grpc", "-H", "te: trailers", "-H", "authorization: Bearer owner",
         "--data-binary", "@-", f"http://{host}/google.firestore.v1.Firestore/{method}"],
        input=frame,
    ).decode("utf-8", "replace")
    headers = {}
    for line in raw.splitlines():
        key, sep, value = line.partition(": ")
        if sep and key.lower() in {"grpc-status", "grpc-message"}:
            headers[key.lower()] = urllib.parse.unquote(value)
    assert "grpc-status" in headers, raw
    return headers["grpc-status"], headers.get("grpc-message", ""), unpack_grpc_frames(bodyfile.read_bytes())


def pb_structured_query(collection):
    return pb_field(2, pb_field(2, collection))


def pb_aggregation(kind):
    if kind == "AggCount":
        return [pb_field(1, b"") + pb_field(7, "c")]
    if kind == "AggSum":
        return [pb_field(2, pb_field(1, pb_field(2, "n"))) + pb_field(7, "s")]
    if kind == "AggAvg":
        return [pb_field(3, pb_field(1, pb_field(2, "n"))) + pb_field(7, "a")]
    if kind == "AggMixed":
        return [
            pb_field(1, b"") + pb_field(7, "c"),
            pb_field(2, pb_field(1, pb_field(2, "n"))) + pb_field(7, "s"),
        ]
    raise AssertionError(kind)


def rest_aggregations(kind):
    if kind == "AggCount":
        return [{"alias": "c", "count": {}}]
    if kind == "AggSum":
        return [{"alias": "s", "sum": {"field": {"fieldPath": "n"}}}]
    if kind == "AggAvg":
        return [{"alias": "a", "avg": {"field": {"fieldPath": "n"}}}]
    if kind == "AggMixed":
        return [
            {"alias": "c", "count": {}},
            {"alias": "s", "sum": {"field": {"fieldPath": "n"}}},
        ]
    raise AssertionError(kind)


def pb_tx_options(mode):
    if mode in ("ReadOnly", "NewReadOnly"):
        return pb_field(2, b"")
    if mode in ("ReadWrite", "NewReadWrite"):
        return pb_field(3, b"")
    raise AssertionError(mode)


def rest_tx_options(mode):
    if mode in ("ReadOnly", "NewReadOnly"):
        return {"readOnly": {}}
    if mode in ("ReadWrite", "NewReadWrite"):
        return {"readWrite": {}}
    raise AssertionError(mode)


def extract_pb_tx(frames, field_number):
    for frame in frames:
        for num, val in decode_pb_fields(frame):
            if num == field_number and isinstance(val, bytes) and val:
                return val
    return None


def start_daemon(binary, reference, profile, root):
    ready = root / "ready.json"
    config = root / "fireemu.json"
    config.write_text(json.dumps({
        "schemaVersion": 1,
        "profile": profile,
        "daemon": {"clockStart": START, "clock": "frozen"},
        "firestore": {"databaseCreateTime": DB_CREATE},
    }))
    cmd = [
        str(binary), "up", "--only", "firestore", "--project", PROJECT,
        "--http-port", "0", "--firestore-port", "0",
        "--ready-file", str(ready), "--config", str(config), "--owner-stdin",
    ]
    if reference:
        cmd += ["--ui-port", "0", "--eventarc-port", "0"]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(400):
        if ready.exists():
            break
        if proc.poll() is not None:
            raise AssertionError(f"daemon exited early: {proc.returncode}")
        time.sleep(0.02)
    if not ready.exists():
        proc.kill()
        proc.wait()
        raise AssertionError("daemon ready file timed out")
    started = json.loads(ready.read_text())
    return proc, started["environment"]["FIRESTORE_EMULATOR_HOST"], urllib.parse.urlsplit(started["controlUrl"]).netloc, started["controlToken"]


def stop_daemon(proc):
    if proc.stdin:
        try:
            proc.stdin.close()
        except OSError:
            pass
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_operation(host, tmpdir, op, transport, tx_mode):
    """Run the target operation at FROZEN and return (op_ok, active_tx_token_or_None)."""
    active_tx = None
    tx_b64 = None
    tx_raw = None

    if tx_mode in ("ReadOnly", "ReadWrite"):
        if transport == "REST":
            st, body = rest_request(host, "POST", f"{REST_ROOT}:beginTransaction", {"options": rest_tx_options(tx_mode)})
            assert st == 200 and "transaction" in body, (st, body)
            tx_b64 = body["transaction"]
            tx_raw = base64.b64decode(tx_b64)
        else:
            st, msg, frames = grpc_call(host, "BeginTransaction",
                                        pb_field(1, DATABASE) + pb_field(2, pb_tx_options(tx_mode)), tmpdir)
            assert st == "0", (st, msg)
            tx_raw = extract_pb_tx(frames, 1)
            assert tx_raw is not None, frames
            tx_b64 = base64.b64encode(tx_raw).decode("ascii")
        active_tx = (tx_b64, tx_raw)

    if op == "Listen":
        assert transport == "gRPC" and tx_mode == "None"
        sq = pb_structured_query("items")
        lreq = pb_field(1, DATABASE) + pb_field(2, pb_field(2, pb_field(1, PARENT) + pb_field(2, sq)) + pb_field(5, 2))
        lp = subprocess.Popen(["node", str(LISTEN_MJS), host, "Listen"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            lp.stdin.write(base64.b64encode(lreq) + b"\n")
            lp.stdin.flush()
            # ADD, DocumentChange(seed), CURRENT, NO_CHANGE
            for _ in range(4):
                line = lp.stdout.readline()
                assert line, "Listen stream closed early"
        finally:
            lp.stdin.close()
            try:
                if lp.wait(timeout=6) != 0:
                    raise AssertionError("Listener exited unsuccessfully")
            except subprocess.TimeoutExpired:
                lp.kill()
                lp.wait()
                raise
        return True, None

    if op in ("NoopCommitEmpty", "NoopCommitVerify", "NoopCommitSameUpdate"):
        # For NoopCommitEmpty inside a transaction, perform a read first so the transaction has read.
        if op == "NoopCommitEmpty" and tx_mode in ("ReadOnly", "ReadWrite"):
            if transport == "REST":
                q = urllib.parse.urlencode({"transaction": tx_b64})
                st, _ = rest_request(host, "GET", f"{REST_ROOT}/items/seed?{q}")
                assert st == 200, st
            else:
                st, msg, _ = grpc_call(host, "GetDocument", pb_field(1, SEED_DOC) + pb_field(3, tx_raw), tmpdir)
                assert st == "0", (st, msg)

        if transport == "REST":
            body = {}
            if op == "NoopCommitEmpty":
                body["writes"] = []
            elif op == "NoopCommitVerify":
                body["writes"] = [{"verify": SEED_DOC, "currentDocument": {"exists": True}}]
            else:
                body["writes"] = [{"update": {"name": SEED_DOC, "fields": {"n": {"integerValue": "10"}}}}]
            if tx_b64 is not None:
                body["transaction"] = tx_b64
            st, _ = rest_request(host, "POST", f"{REST_ROOT}:commit", body)
            return st == 200, None
        else:
            req = pb_field(1, DATABASE)
            if op == "NoopCommitVerify":
                write = pb_field(5, SEED_DOC) + pb_field(4, pb_field(1, 1))
                req += pb_field(2, write)
            elif op == "NoopCommitSameUpdate":
                val = pb_field(2, 10)
                entry = pb_field(1, "n") + pb_field(2, val)
                doc = pb_field(1, SEED_DOC) + pb_field(2, entry)
                req += pb_field(2, pb_field(1, doc))
            if tx_raw is not None:
                req += pb_field(3, tx_raw)
            st, msg, _ = grpc_call(host, "Commit", req, tmpdir)
            assert st == "0", (st, msg)
            return True, None

    if transport == "REST":
        if op == "Get":
            qs = f"?{urllib.parse.urlencode({'transaction': tx_b64})}" if tx_b64 else ""
            st, _ = rest_request(host, "GET", f"{REST_ROOT}/items/seed{qs}")
            return st == 200, active_tx
        if op == "ListDocuments":
            qs = f"?{urllib.parse.urlencode({'transaction': tx_b64})}" if tx_b64 else ""
            st, _ = rest_request(host, "GET", f"{REST_ROOT}/items{qs}")
            return st == 200, active_tx
        if op == "ListCollectionIds":
            st, _ = rest_request(host, "POST", f"{REST_ROOT}:listCollectionIds", {})
            return st == 200, None
        if op == "BatchGet":
            body = {"documents": [SEED_DOC]}
            if tx_b64 is not None:
                body["transaction"] = tx_b64
            elif tx_mode in ("NewReadOnly", "NewReadWrite"):
                body["newTransaction"] = rest_tx_options(tx_mode)
            st, reply = rest_request(host, "POST", f"{REST_ROOT}:batchGet", body)
            if st == 200 and tx_mode in ("NewReadOnly", "NewReadWrite"):
                minted = next(item["transaction"] for item in reply if "transaction" in item)
                active_tx = (minted, base64.b64decode(minted))
            return st == 200, active_tx
        if op in ("RunQuery", "ExplainPlanQuery", "ExplainAnalyzeQuery"):
            body = {"structuredQuery": {"from": [{"collectionId": "items"}]}}
            if op == "ExplainPlanQuery":
                body["explainOptions"] = {"analyze": False}
            elif op == "ExplainAnalyzeQuery":
                body["explainOptions"] = {"analyze": True}
            if tx_b64 is not None:
                body["transaction"] = tx_b64
            elif tx_mode in ("NewReadOnly", "NewReadWrite"):
                body["newTransaction"] = rest_tx_options(tx_mode)
            st, reply = rest_request(host, "POST", f"{REST_ROOT}:runQuery", body)
            if st == 200 and tx_mode in ("NewReadOnly", "NewReadWrite"):
                minted = next(item["transaction"] for item in reply if "transaction" in item)
                active_tx = (minted, base64.b64decode(minted))
            return st == 200, active_tx
        if op in ("AggCount", "AggSum", "AggAvg", "AggMixed", "ExplainPlanAgg", "ExplainAnalyzeAgg"):
            agg_kind = "AggCount" if op.startswith("Explain") else op
            body = {
                "structuredAggregationQuery": {
                    "structuredQuery": {"from": [{"collectionId": "items"}]},
                    "aggregations": rest_aggregations(agg_kind),
                }
            }
            if op == "ExplainPlanAgg":
                body["explainOptions"] = {"analyze": False}
            elif op == "ExplainAnalyzeAgg":
                body["explainOptions"] = {"analyze": True}
            if tx_b64 is not None:
                body["transaction"] = tx_b64
            elif tx_mode in ("NewReadOnly", "NewReadWrite"):
                body["newTransaction"] = rest_tx_options(tx_mode)
            st, reply = rest_request(host, "POST", f"{REST_ROOT}:runAggregationQuery", body)
            if st == 200 and tx_mode in ("NewReadOnly", "NewReadWrite"):
                minted = next(item["transaction"] for item in reply if "transaction" in item)
                active_tx = (minted, base64.b64decode(minted))
            return st == 200, active_tx
        raise AssertionError(op)

    # gRPC transport
    if op == "Get":
        req = pb_field(1, SEED_DOC)
        if tx_raw is not None:
            req += pb_field(3, tx_raw)
        st, msg, _ = grpc_call(host, "GetDocument", req, tmpdir)
        assert st == "0", (st, msg)
        return True, active_tx
    if op == "ListDocuments":
        req = pb_field(1, PARENT) + pb_field(2, "items")
        if tx_raw is not None:
            req += pb_field(8, tx_raw)
        st, msg, _ = grpc_call(host, "ListDocuments", req, tmpdir)
        assert st == "0", (st, msg)
        return True, active_tx
    if op == "ListCollectionIds":
        st, msg, _ = grpc_call(host, "ListCollectionIds", pb_field(1, PARENT), tmpdir)
        assert st == "0", (st, msg)
        return True, None
    if op == "BatchGet":
        req = pb_field(1, DATABASE) + pb_field(2, SEED_DOC)
        if tx_raw is not None:
            req += pb_field(4, tx_raw)
        elif tx_mode in ("NewReadOnly", "NewReadWrite"):
            req += pb_field(5, pb_tx_options(tx_mode))
        st, msg, frames = grpc_call(host, "BatchGetDocuments", req, tmpdir)
        assert st == "0", (st, msg)
        if tx_mode in ("NewReadOnly", "NewReadWrite"):
            minted = extract_pb_tx(frames, 3)
            assert minted is not None, frames
            active_tx = (base64.b64encode(minted).decode("ascii"), minted)
        return True, active_tx
    if op in ("RunQuery", "ExplainPlanQuery", "ExplainAnalyzeQuery"):
        req = pb_field(1, PARENT) + pb_field(2, pb_structured_query("items"))
        if tx_raw is not None:
            req += pb_field(5, tx_raw)
        elif tx_mode in ("NewReadOnly", "NewReadWrite"):
            req += pb_field(6, pb_tx_options(tx_mode))
        if op == "ExplainPlanQuery":
            req += pb_field(10, b"")
        elif op == "ExplainAnalyzeQuery":
            req += pb_field(10, pb_field(1, 1))
        st, msg, frames = grpc_call(host, "RunQuery", req, tmpdir)
        assert st == "0", (st, msg)
        if tx_mode in ("NewReadOnly", "NewReadWrite"):
            minted = extract_pb_tx(frames, 2)
            assert minted is not None, frames
            active_tx = (base64.b64encode(minted).decode("ascii"), minted)
        return True, active_tx
    if op in ("AggCount", "AggSum", "AggAvg", "AggMixed", "ExplainPlanAgg", "ExplainAnalyzeAgg"):
        agg_kind = "AggCount" if op.startswith("Explain") else op
        saq = pb_field(1, pb_structured_query("items"))
        for agg in pb_aggregation(agg_kind):
            saq += pb_field(3, agg)
        req = pb_field(1, PARENT) + pb_field(2, saq)
        if tx_raw is not None:
            req += pb_field(4, tx_raw)
        elif tx_mode in ("NewReadOnly", "NewReadWrite"):
            req += pb_field(5, pb_tx_options(tx_mode))
        if op == "ExplainPlanAgg":
            req += pb_field(8, b"")
        elif op == "ExplainAnalyzeAgg":
            req += pb_field(8, pb_field(1, 1))
        st, msg, frames = grpc_call(host, "RunAggregationQuery", req, tmpdir)
        assert st == "0", (st, msg)
        if tx_mode in ("NewReadOnly", "NewReadWrite"):
            minted = extract_pb_tx(frames, 2)
            assert minted is not None, frames
            active_tx = (base64.b64encode(minted).decode("ascii"), minted)
        return True, active_tx
    raise AssertionError(op)


def probe_row(binary, reference, row):
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        proc, host, ctl, ctok = start_daemon(binary, reference, row["Profile"], root)
        try:
            # Seed items/seed at START (T0), then advance frozen clock to FROZEN (T1 = T0 + 1s).
            st, _ = rest_request(host, "PATCH", f"{REST_ROOT}/items/seed", {"fields": {"n": {"integerValue": "10"}}})
            assert st == 200, st
            st, _ = rest_request(ctl, "POST", "/v1/sessions/default/clock:advance", {"seconds": 1}, ctok)
            assert st == 200, st

            op_ok, active_tx = run_operation(host, tmp, row["Operation"], row["Transport"], row["Transaction"])
            assert op_ok, row

            # Write two documents in collection `other` at FROZEN (does not contend with locks on `items`).
            st1, w1 = rest_request(host, "PATCH", f"{REST_ROOT}/other/probe", {"fields": {"v": {"integerValue": "1"}}})
            assert st1 == 200, (st1, w1)
            st2, w2 = rest_request(host, "PATCH", f"{REST_ROOT}/other/probe2", {"fields": {"v": {"integerValue": "2"}}})
            assert st2 == 200, (st2, w2)

            # Replay collection `other` at explicit readTime = FROZEN.
            st_r, replay = rest_request(host, "POST", f"{REST_ROOT}:runQuery", {
                "readTime": FROZEN,
                "structuredQuery": {"from": [{"collectionId": "other"}]},
            })
            assert st_r == 200, (st_r, replay)
            replay_docs = sorted(
                item["document"]["name"].rsplit("/", 1)[-1]
                for item in replay if isinstance(item, dict) and "document" in item
            )

            result = {
                "first_write": w1["updateTime"],
                "second_write": w2["updateTime"],
                "replay_at_frozen": replay_docs,
            }

            if active_tx is not None:
                tx_b64, _ = active_tx
                qs = urllib.parse.urlencode({"transaction": tx_b64})
                g_st, _ = rest_request(host, "GET", f"{REST_ROOT}/other/probe?{qs}")
                q_st, q_body = rest_request(host, "POST", f"{REST_ROOT}:runQuery", {
                    "transaction": tx_b64,
                    "structuredQuery": {"from": [{"collectionId": "other"}]},
                })
                assert q_st == 200, (q_st, q_body)
                in_tx_docs = [item["document"]["name"] for item in q_body if isinstance(item, dict) and "document" in item]
                result["tx_isolated_get"] = g_st
                result["tx_isolated_query"] = in_tx_docs
                rb_st, _ = rest_request(host, "POST", f"{REST_ROOT}:rollback", {"transaction": tx_b64})
                assert rb_st == 200, rb_st
            return result
        finally:
            stop_daemon(proc)


def probe_edge_cases(binary, reference, profile):
    """Edge cases beyond the main PICT table: empty tx commit without prior read, and verify/empty commit after a write at T1."""
    results = {}
    for case in ("tx_ro_empty_no_read", "tx_rw_empty_no_read", "verify_after_t1_write", "empty_after_t1_write"):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            proc, host, ctl, ctok = start_daemon(binary, reference, profile, root)
            try:
                st, _ = rest_request(host, "PATCH", f"{REST_ROOT}/items/seed", {"fields": {"n": {"integerValue": "10"}}})
                assert st == 200
                st, _ = rest_request(ctl, "POST", "/v1/sessions/default/clock:advance", {"seconds": 1}, ctok)
                assert st == 200
                if case in ("tx_ro_empty_no_read", "tx_rw_empty_no_read"):
                    opts = {"readOnly": {}} if case == "tx_ro_empty_no_read" else {"readWrite": {}}
                    st, tx = rest_request(host, "POST", f"{REST_ROOT}:beginTransaction", {"options": opts})
                    assert st == 200
                    st, _ = rest_request(host, "POST", f"{REST_ROOT}:commit", {"transaction": tx["transaction"], "writes": []})
                    assert st == 200
                    _, w1 = rest_request(host, "PATCH", f"{REST_ROOT}/other/probe", {"fields": {"v": {"integerValue": "1"}}})
                    results[case] = {"first_write": w1["updateTime"]}
                elif case == "verify_after_t1_write":
                    _, w0 = rest_request(host, "PATCH", f"{REST_ROOT}/other/w0", {"fields": {"v": {"integerValue": "0"}}})
                    _, vc = rest_request(host, "POST", f"{REST_ROOT}:commit", {
                        "writes": [{"verify": SEED_DOC, "currentDocument": {"exists": True}}]
                    })
                    _, w1 = rest_request(host, "PATCH", f"{REST_ROOT}/other/w1", {"fields": {"v": {"integerValue": "1"}}})
                    results[case] = {"w0": w0["updateTime"], "verify_commit": vc.get("commitTime"), "w1": w1["updateTime"]}
                elif case == "empty_after_t1_write":
                    _, w0 = rest_request(host, "PATCH", f"{REST_ROOT}/other/w0", {"fields": {"v": {"integerValue": "0"}}})
                    st, _ = rest_request(host, "POST", f"{REST_ROOT}:commit", {"writes": []})
                    assert st == 200
                    _, w1 = rest_request(host, "PATCH", f"{REST_ROOT}/other/w1", {"fields": {"v": {"integerValue": "1"}}})
                    results[case] = {"w0": w0["updateTime"], "w1": w1["updateTime"]}
            finally:
                stop_daemon(proc)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    parser.add_argument("--count", type=int, default=0, help="Limit PICT rows (0 = all rows)")
    parser.add_argument("--seed", type=int, default=793, help="Deterministic seed when sampling with --count")
    args = parser.parse_args()

    started = time.monotonic()
    with TABLE.open(newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    if args.count > 0 and args.count < len(rows):
        rng = random.Random(args.seed)
        rows = rng.sample(rows, args.count)

    native = args.native.resolve()
    reference = args.reference.resolve()

    unexpected = []
    seen_known = set()
    for row in rows:
        key = f"{row['Operation']}|{row['Transport']}|{row['Transaction']}|{row['Profile']}"
        rust_res = probe_row(reference, True, row)
        c_res = probe_row(native, False, row)
        if rust_res != c_res:
            if key in KNOWN_DIFFERENCES:
                seen_known.add(key)
            else:
                unexpected.append((key, rust_res, c_res))

    edge_count = 0
    for profile in ("emulator", "strict"):
        rust_edges = probe_edge_cases(reference, True, profile)
        c_edges = probe_edge_cases(native, False, profile)
        for name in sorted(rust_edges):
            edge_count += 1
            key = f"edge:{name}|{profile}"
            if rust_edges[name] != c_edges[name]:
                if key in KNOWN_DIFFERENCES:
                    seen_known.add(key)
                else:
                    unexpected.append((key, rust_edges[name], c_edges[name]))

    stale_known = sorted(set(KNOWN_DIFFERENCES) - seen_known)
    elapsed = time.monotonic() - started

    for key, rust_res, c_res in unexpected:
        print(f"DIFF {key}: Rust={rust_res} C={c_res}")
    for key in stale_known:
        print(f"STALE KNOWN_DIFFERENCE {key}: {KNOWN_DIFFERENCES[key]}")

    total = len(rows) + edge_count
    print(f"Checked {total} cases ({len(rows)} PICT + {edge_count} edge) in {elapsed:.2f}s: "
          f"{len(unexpected)} unexpected differences, {len(seen_known)} known differences, {len(stale_known)} stale")
    if unexpected or stale_known:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
