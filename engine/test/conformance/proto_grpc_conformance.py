"""Compare Firestore responses for the fixed proto decoder corpus.

## Target Files
femu_services.c, femu_services_internal.h, femu_fs_admin_grpc.c, femu_pb_schema.inc and proto_string_fields.json. Check every served request against prost before semantic validation. Existing group and depth probes cover malformed messages. Empty Commit must also match response bytes.
## PICT
The priority table combines path and two errors. The original cases exhaust every reachable (RPC, string declaration) pair with one fixed invalid byte, using the shortest enclosing path. Map entries are messages and recursive types are visited once per RPC.
## TLA+
Inapplicable. The decoder is stateless.
"""
import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from urllib.parse import unquote

from hpack import Decoder
import h2_frames as h


def varint(n):
    if n < 128:
        return bytes([n])
    return bytes([128 | (n & 127)]) + varint(n >> 7)


def field(n, data):
    return varint(8 * n + 2) + varint(len(data)) + data


SCHEMA = json.loads(Path(__file__).with_name("proto_string_fields.json").read_text())


def invalid_strings():
    for rpc, root in SCHEMA["requests"].items():
        queue = [(root, ())]
        seen = {root}
        for message, path in queue:
            for number, name, _, target in SCHEMA["messages"][message]:
                if target == "string":
                    data = field(number, b"\xff")
                    for parent in reversed(path):
                        data = field(parent, data)
                    yield f"utf8-{rpc.split('/')[-1]}-{message}.{name}", (rpc, data)
                elif target not in seen:
                    queue.append((target, path + (number,)))
                    seen.add(target)


def recursive_invalid_strings():
    """Exercise 3-5 levels of recursive message nesting (Value cycles and StructuredQuery.Filter cycles)."""
    bad = b"\xff"

    def wrap(data, *tags):
        for tag in reversed(tags):
            data = field(tag, data)
        return data

    def map_val(key, val, prefix=b""):
        return field(6, prefix + field(1, field(1, key) + field(2, val)))

    def arr_val(val, prefix=b""):
        return field(9, prefix + field(1, val))

    def fn_arg_val(val):
        return field(20, field(1, b"fn") + field(2, val))

    def fn_opt_val(key, val):
        return field(20, field(1, b"fn") + field(3, field(1, key) + field(2, val)))

    def pipe_arg_val(val):
        return field(21, field(1, field(1, b"st") + field(2, val)))

    def pipe_opt_val(key, val):
        return field(21, field(1, field(1, b"st") + field(3, field(1, key) + field(2, val))))

    def composite(inner, prefix=b""):
        # Filter.composite_filter (1) -> CompositeFilter.filters (2) -> Filter
        return field(1, prefix + field(2, inner))

    valid_entry = field(1, field(1, b"ok") + field(2, b"\x10\x01"))
    valid_elem = field(1, b"\x10\x01")
    valid_filter = field(2, field(3, field(2, field(2, b"ok"))))
    unknown_group = bytes.fromhex("fb010801fc01")

    def doc_commit(val):
        doc = field(2, field(1, b"k") + field(2, val))
        return "/google.firestore.v1.Firestore/Commit", field(2, field(1, doc))

    def doc_update(val):
        doc = field(2, field(1, b"k") + field(2, val))
        return "/google.firestore.v1.Firestore/UpdateDocument", field(1, doc)

    def doc_create(val):
        doc = field(2, field(1, b"k") + field(2, val))
        return "/google.firestore.v1.Firestore/CreateDocument", field(4, doc)

    def doc_batch_write(val):
        doc = field(2, field(1, b"k") + field(2, val))
        return "/google.firestore.v1.Firestore/BatchWrite", field(2, field(1, doc))

    def doc_write_stream(val):
        doc = field(2, field(1, b"k") + field(2, val))
        return "/google.firestore.v1.Firestore/Write", field(3, field(1, doc))

    # 1. Value -> MapValue -> Value (depths 3, 4, 5) for string_value, reference_value,
    #    field_reference_value, variable_reference_value, and MapValue.FieldsEntry.key.
    for depth in (3, 4, 5):
        v_str = field(17, bad)
        for _ in range(depth):
            v_str = map_val(b"m", v_str)
        yield f"utf8-deep-Commit-MapValue-d{depth}-string", doc_commit(v_str)

    v_ref = field(5, bad)
    v_fref = field(19, bad)
    v_vref = field(22, bad)
    v_mkey = field(6, field(1, field(1, bad)))
    for i in range(4):
        pref = valid_entry if i == 1 else (unknown_group if i == 2 else b"")
        v_ref = map_val(b"m", v_ref, pref)
        v_fref = map_val(b"m", v_fref, pref)
        v_vref = map_val(b"m", v_vref, pref)
        v_mkey = map_val(b"m", v_mkey, pref)
    yield "utf8-deep-Commit-MapValue-d4-reference", doc_commit(v_ref)
    yield "utf8-deep-UpdateDocument-MapValue-d4-field_ref", doc_update(v_fref)
    yield "utf8-deep-CreateDocument-MapValue-d4-var_ref", doc_create(v_vref)
    yield "utf8-deep-BatchWrite-MapValue-d4-key", doc_batch_write(v_mkey)

    # 2. Value -> ArrayValue -> Value (depths 3, 5) with leading valid elements and unknown group.
    for depth in (3, 5):
        v_arr = field(17, bad)
        for i in range(depth):
            pref = valid_elem if i % 2 == 0 else unknown_group
            v_arr = arr_val(v_arr, pref)
        yield f"utf8-deep-Commit-ArrayValue-d{depth}-string", doc_commit(v_arr)

    # 3. Mixed Value cycles: MapValue <-> ArrayValue (depth 5), plus FieldTransform / Write stream.
    v_mix = map_val(b"a", arr_val(map_val(b"b", arr_val(map_val(b"c", field(17, bad), valid_entry), valid_elem)), valid_elem))
    yield "utf8-deep-Commit-MapArray-d5-string", doc_commit(v_mix)
    yield "utf8-deep-Write-MapArray-d5-string", doc_write_stream(v_mix)
    yield "utf8-deep-Commit-FieldTransform-MapArray-d5", (
        "/google.firestore.v1.Firestore/Commit",
        wrap(v_mix, 2, 7, 3),
    )

    # 4. Function & Pipeline Value cycles (depths 3-4) via Commit and ExecutePipeline.
    v_fn_arg = fn_arg_val(fn_opt_val(b"o", fn_arg_val(map_val(b"k", field(17, bad)))))
    v_fn_name = fn_opt_val(b"o1", fn_arg_val(fn_opt_val(b"o2", field(20, field(1, bad)))))
    v_fn_opt_key = fn_arg_val(fn_opt_val(b"o1", fn_arg_val(field(20, field(3, field(1, bad))))))
    yield "utf8-deep-Commit-Function-d4-string", doc_commit(v_fn_arg)
    yield "utf8-deep-Commit-Function-d4-name", doc_commit(v_fn_name)
    yield "utf8-deep-Commit-Function-d4-opt_key", doc_commit(v_fn_opt_key)

    v_pipe_str = pipe_arg_val(pipe_opt_val(b"p", pipe_arg_val(arr_val(field(17, bad)))))
    v_pipe_name = pipe_opt_val(b"p1", pipe_arg_val(pipe_opt_val(b"p2", field(21, field(1, field(1, bad))))))
    v_pipe_key = pipe_arg_val(map_val(b"m", pipe_opt_val(b"p", field(21, field(1, field(3, field(1, bad)))))))
    yield "utf8-deep-Commit-Pipeline-d4-string", doc_commit(v_pipe_str)
    yield "utf8-deep-ExecutePipeline-Pipeline-d4-name", (
        "/google.firestore.v1.Firestore/ExecutePipeline",
        wrap(v_pipe_name, 2, 2, 2),
    )
    yield "utf8-deep-ExecutePipeline-Pipeline-d4-opt_key", (
        "/google.firestore.v1.Firestore/ExecutePipeline",
        wrap(v_pipe_key, 2, 1, 1, 2),
    )

    # 5. StructuredQuery.Filter -> CompositeFilter -> Filter cycles (depths 3, 4, 5)
    #    ending in FieldFilter.field, UnaryFilter.field, and FieldFilter.value (with nested Value).
    for depth in (3, 4, 5):
        flt = field(2, field(1, field(2, bad)))  # Filter -> FieldFilter -> FieldReference.field_path
        for i in range(depth):
            flt = composite(flt, valid_filter if i == 0 else b"")
        yield f"utf8-deep-RunQuery-Filter-d{depth}-field_path", (
            "/google.firestore.v1.Firestore/RunQuery",
            wrap(flt, 2, 3),
        )

    flt_unary = field(3, field(2, field(2, bad)))  # Filter -> UnaryFilter -> FieldReference.field_path
    flt_val = field(2, field(3, v_mix))  # Filter -> FieldFilter.value -> 5-level Map/Array Value
    for i in range(4):
        pref = valid_filter if i == 1 else (unknown_group if i == 2 else b"")
        flt_unary = composite(flt_unary, pref)
        flt_val = composite(flt_val, pref)

    yield "utf8-deep-RunQuery-Filter-d4-unary", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(flt_unary, 2, 3),
    )
    yield "utf8-deep-RunQuery-Filter-d4-Value-d5", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(flt_val, 2, 3),
    )
    yield "utf8-deep-RunAggregationQuery-Filter-d4-Value-d5", (
        "/google.firestore.v1.Firestore/RunAggregationQuery",
        wrap(flt_val, 2, 1, 3),
    )
    yield "utf8-deep-PartitionQuery-Filter-d4-unary", (
        "/google.firestore.v1.Firestore/PartitionQuery",
        wrap(flt_unary, 2, 3),
    )
    yield "utf8-deep-Listen-Filter-d4-Value-d5", (
        "/google.firestore.v1.Firestore/Listen",
        wrap(flt_val, 2, 2, 2, 3),
    )
    yield "utf8-deep-RunQuery-Cursor-MapArray-d5", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(v_mix, 2, 7, 1),
    )
    yield "utf8-deep-RunQuery-FindNearest-MapArray-d5", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(v_mix, 2, 9, 2),
    )
    # Also cover the remaining non-shortest edges of proto_string_fields.json.
    yield "utf8-deep-RunQuery-OrderBy-field_path", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(bad, 2, 4, 1, 2),
    )
    yield "utf8-deep-RunQuery-EndAt-Value", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(v_mix, 2, 8, 1),
    )
    yield "utf8-deep-RunQuery-FindNearest-vector_field", (
        "/google.firestore.v1.Firestore/RunQuery",
        wrap(bad, 2, 9, 1, 2),
    )
    yield "utf8-deep-RunAggregationQuery-Sum-field_path", (
        "/google.firestore.v1.Firestore/RunAggregationQuery",
        wrap(bad, 2, 3, 2, 1, 2),
    )
    yield "utf8-deep-RunAggregationQuery-Avg-field_path", (
        "/google.firestore.v1.Firestore/RunAggregationQuery",
        wrap(bad, 2, 3, 3, 1, 2),
    )
    yield "utf8-deep-UpdateDocument-mask", (
        "/google.firestore.v1.Firestore/UpdateDocument",
        wrap(bad, 3, 1),
    )
    yield "utf8-deep-Commit-DocTransform-maximum", (
        "/google.firestore.v1.Firestore/Commit",
        wrap(v_mix, 2, 6, 2, 4),
    )
    yield "utf8-deep-Commit-DocTransform-minimum", (
        "/google.firestore.v1.Firestore/Commit",
        wrap(v_mix, 2, 6, 2, 5),
    )
    yield "utf8-deep-Commit-DocTransform-append_missing", (
        "/google.firestore.v1.Firestore/Commit",
        wrap(v_mix, 2, 6, 2, 6, 1),
    )
    yield "utf8-deep-Commit-DocTransform-remove_all", (
        "/google.firestore.v1.Firestore/Commit",
        wrap(v_mix, 2, 6, 2, 7, 1),
    )


def cases():
    db = f"projects/{h.PROJECT_ID}/databases/(default)".encode()
    name = db + b"/documents/c/d"
    database = field(1, db)
    document = field(1, name)

    def commit(write):
        return "Commit", database + field(2, write)

    def value(v):
        entry = field(1, b"x") + field(2, v)
        return commit(field(1, document + field(2, entry)))

    result = {}
    for label, group in [("empty", "fb01fc01"), ("field", "fb010801fc01"),
                         ("nested", "fb010b0cfc01"), ("mismatch", "fb010b14fc01")]:
        g = bytes.fromhex(group)
        for carrier, request in {
            "Value": value(b"\x10\x01" + g),
            "Document": commit(field(1, document + g)),
            "Write": commit(field(2, name) + g),
            "GetDocument": ("GetDocument", document + g),
            "RunQuery": ("RunQuery", field(1, db + b"/documents") + g),
            "Commit": ("Commit", database + field(2, field(2, name)) + g),
            "BatchGetDocuments": ("BatchGetDocuments", database + field(2, name) + g),
        }.items():
            result[f"group-{carrier}-{label}"] = request
    result["empty-value"] = value(b"")
    result["oneof"] = commit(field(2, b"a") + field(5, name))
    result["utf8-Write"] = commit(field(2, b"\xff"))
    for method in ["GetDocument", "RunQuery", "Commit", "BatchGetDocuments"]:
        result["utf8-" + method] = (method, database + field(2, b"\xff")
                                    if method == "BatchGetDocuments" else field(1, b"\xff"))
    v = b"\x10\x01"
    for depth in range(1, 52):
        v = field(9, field(1, v))
        if depth in (21, 49, 50, 51):
            result[f"depth-{depth}"] = value(v)
    result["empty-commit"] = ("Commit", database)
    result.update(invalid_strings())
    result.update(recursive_invalid_strings())
    return result


def priority_cases():
    errors = {"utf8": field(17, b"\xff"), "group": bytes.fromhex("fb010b14fc01"),
              "wire": b"\x12\x00", "truncated": b"\x80"}
    tests = {}
    with Path("verification/pict/proto_priority.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            path, first, last = row["Path"], row["First"], row["Last"]
            value = errors[first] + errors[last]
            outer = {"Map": field(6, field(1, field(2, value))),
                     "Function": field(20, field(2, value)),
                     "Pipeline": field(21, field(1, field(2, value)))}[path]
            doc = field(2, field(1, b"k") + field(2, outer))
            tests[f"{path}-{first}-{last}"] = "Commit", field(2, field(1, doc))
    parent = field(1, f"projects/{h.PROJECT_ID}/databases/(default)/documents".encode())
    tests.update({
        "database-short": ("/google.firestore.admin.v1.FirestoreAdmin/GetDatabase", b"\x0a\x10p"),
        "database-name": ("/google.firestore.admin.v1.FirestoreAdmin/GetDatabase", b"\x08\x01"),
        "partition-time": ("PartitionQuery", parent + field(6, b"\x08")),
        "query-explain": ("RunQuery", parent + field(10, b"\x08")),
        "collection-zero": ("ListCollectionIds", parent + b"\x00\x01"),
        "collection-short": ("ListCollectionIds", parent + b"\x10"),
        "list-page-size": ("ListDocuments", parent + field(2, b"c") + field(3, b"not-a-varint")),
        "query-unclosed-group": ("RunQuery", parent + field(2, b"\x53")),
        "collection-options": ("ListCollectionIds", parent + b"\x28\x01"),
    })
    return tests


def rpc(port, method, data, capture=None):
    c = h.Conn(port)
    try:
        c.handshake()
        path = method if method.startswith("/") else "/google.firestore.v1.Firestore/" + method
        c.send(h.headers(1, block=h.request_block(path)) +
               h.frame(h.DATA, h.END_STREAM, 1, b"\0" + len(data).to_bytes(4, "big") + data))
        decoder = Decoder()
        metadata = {}
        body = b""
        while True:
            response = c.read()
            if not isinstance(response, tuple):
                raise RuntimeError(response)
            kind, flags, stream, payload = response
            if stream != 1:
                continue
            if capture is not None:
                capture.write(h.frame(kind, flags, stream, payload))
            if kind == h.HEADERS:
                metadata.update(decoder.decode(payload))
            elif kind == h.DATA:
                body += payload
            else:
                raise RuntimeError(response)
            if flags & h.END_STREAM:
                return metadata["grpc-status"], unquote(metadata.get("grpc-message", "")), body.hex(), metadata.get("grpc-message", "")
    finally:
        c.s.close()


def run(binary, reference, tests, capture=None, profile=None):
    with tempfile.TemporaryDirectory() as tmp:
        # Own the child before waiting for readiness so startup failures also reap it.
        ready = Path(tmp) / "ready"
        config = Path(tmp) / "fireemu.json"
        settings = {"schemaVersion": 1}
        if profile:
            settings["profile"] = profile
        config.write_text(json.dumps(settings) + "\n")
        args = [binary, "up", "--only", "firestore", "--project", h.PROJECT_ID,
                "--http-port", "0", "--firestore-port", "0", "--ready-file", ready, "--config", config]
        if reference:
            args.extend(["--ui-port", "0", "--eventarc-port", "0"])
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 8
            while not ready.exists() or not ready.stat().st_size:
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"{binary} failed to start")
                time.sleep(0.02)
            host = json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
            port = int(host.rsplit(":", 1)[1])
            return {key: rpc(port, *args, capture=capture) for key, args in tests.items()}
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def pipeline_depth(profile):
    value = b""
    for _ in range(50):
        value = field(9, field(1, value))
    return {f"pipeline-depth-{profile}": ("ExecutePipeline", field(2, field(1, field(1, field(2, value)))))}


def main():
    tests = cases()
    parser = argparse.ArgumentParser()
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument("--priority", action="store_true")
    parser.add_argument("--capture", type=Path)
    subset.add_argument("--only", choices=tests)
    args = parser.parse_args()
    if args.priority:
        tests = priority_cases()
    if args.only:
        tests = {args.only: tests[args.only]}
    ref_bin = os.getenv("FEMU_FIREEMU_REFERENCE")
    if ref_bin:
        expected_bin = Path(ref_bin)
    else:
        root = Path(subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], text=True).strip()).parent
        ref = Path(os.getenv("FEMU_PROTO_REFERENCE", root / "docs.local/handoff/codex-takeover/ref-0793/reference"))
        expected_bin = ref / "target/release/fireemu"
    with (args.capture or Path(os.devnull)).open("wb") as capture:
        actual = run("./build/femu_cli", False, tests, capture)
    expected = run(expected_bin, True, tests)
    if args.priority:
        for profile in ("strict", "emulator"):
            depth = pipeline_depth(profile)
            actual.update(run("./build/femu_cli", False, depth, profile=profile))
            expected.update(run(expected_bin, True, depth, profile=profile))
            tests.update(depth)
        pins = json.loads(Path(__file__).with_name("proto_grpc_policy.json").read_text())
        differences = {key for key in tests if actual[key] != expected[key]}
        unexpected = differences ^ pins.keys()
        for key in differences & pins.keys():
            pin = pins[key]
            if not pin["reason"].strip() or list(actual[key]) != pin["native"] or list(expected[key]) != pin["reference"]:
                unexpected.add(key)
        for key in sorted(unexpected):
            print(key, "new, changed or stale", actual.get(key), expected.get(key))
        print(f"{len(tests)} cases, {len(differences)} observed differences, {len(pins)} known, {len(unexpected)} unexplained")
        return int(bool(unexpected))
    for key in tests:
        if key.startswith("utf8-") and (expected[key][0] != "13" or
                                        not expected[key][1].endswith("invalid string value: data is not UTF-8 encoded")):
            raise RuntimeError(f"{key} did not reach the reference string decoder: {expected[key]}")
        if actual[key] != expected[key]:
            print(key, "C", actual[key], "reference", expected[key])
        else:
            print(key, "OK", actual[key][0])
    print(f"{len(tests)} cases, {sum(actual[k] != expected[k] for k in tests)} differences")
    return int(actual != expected)


if __name__ == "__main__":
    raise SystemExit(main())
