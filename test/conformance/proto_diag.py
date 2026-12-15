"""Compare the acceptance, cause, stack and rendering independently of either server."""
import csv
import json
import random
import re
from pathlib import Path
import subprocess
import sys

from proto_grpc_conformance import SCHEMA, cases, varint


def descriptors():
    from google.protobuf.descriptor_pb2 import FileDescriptorSet

    messages = {}

    def visit(prefix, message):
        name = prefix + "." + message.name
        messages[name] = message
        for child in message.nested_type:
            visit(name, child)

    for file in FileDescriptorSet.FromString(Path("build/fs.pb").read_bytes()).file:
        for message in file.message_type:
            visit("." + file.package, message)
    return messages


def schema():
    messages = descriptors()
    offsets = {}
    queue = list(dict.fromkeys(SCHEMA["requests"].values()))
    offset = 1
    for name in queue:
        offsets[name] = offset
        offset += len(messages[name].field) + 1
        for field in messages[name].field:
            if field.type == field.TYPE_MESSAGE and field.type_name not in queue:
                queue.append(field.type_name)
    print("static const femu_pb_field fields[] = {{0},")
    for name in queue:
        msg = messages[name]
        contexts = {n: ctx for n, _, ctx, _ in SCHEMA["messages"].get(name, [])}
        for f in msg.field:
            nested = offsets.get(f.type_name, 0)
            is_map = nested and messages[f.type_name].options.map_entry
            if f.type in (f.TYPE_STRING, f.TYPE_BYTES, f.TYPE_MESSAGE):
                wire = 2
            elif f.type in (f.TYPE_DOUBLE, f.TYPE_FIXED64, f.TYPE_SFIXED64):
                wire = 1
            elif f.type in (f.TYPE_FLOAT, f.TYPE_FIXED32, f.TYPE_SFIXED32):
                wire = 5
            else:
                wire = 0
            key = msg.oneof_decl[f.oneof_index].name if f.HasField("oneof_index") and not f.proto3_optional else f.name
            key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower()
            # prost maps well-known wrapper messages to primitive Rust types. Their merge errors have no field frame.
            wrapper = name in {".google.protobuf." + t + "Value" for t in
                               ("Double", "Float", "Int64", "UInt64", "Int32", "UInt32", "Bool", "String", "Bytes")}
            if key in ("type", "where"):
                key = "r#" + key
            label = "" if msg.options.map_entry or wrapper else msg.name + "." + key
            if f.number in contexts and contexts[f.number] != label:
                raise ValueError(f"stale context for {name}.{f.name}: {label}")
            print(f'  {{{f.number},{nested},{wire},{int(f.type == f.TYPE_STRING)},{int(is_map)},'
                  f'{int(f.label == f.LABEL_REPEATED and wire != 2)},{json.dumps(label)}}},')
        print("  {0},")
    print("};\nstatic const struct { const char *rpc; unsigned root; } roots[] = {")
    for rpc, name in SCHEMA["requests"].items():
        print(f'  {{"{rpc}", {offsets[name]}}},')
    print("};")


def field_cases():
    """Use the shortest path to each reachable message, including scalar-only messages."""
    from proto_grpc_conformance import field
    messages = descriptors()
    queue = [(rpc, name, ()) for rpc, name in SCHEMA["requests"].items()]
    seen = set()
    for rpc, name, path in queue:
        if name in seen:
            continue
        seen.add(name)
        for f in messages[name].field:
            if f.type == f.TYPE_MESSAGE:
                queue.append((rpc, f.type_name, path + (f.number,)))
            for wire in range(6):
                payload = varint(f.number * 8 + wire)
                for parent in reversed(path):
                    payload = field(parent, payload)
                yield rpc, payload


def compare():
    tests = cases()
    if len(tests) != 342:
        raise ValueError("product corpus size changed")
    paths = {rpc.split("/")[-1]: rpc for rpc in SCHEMA["requests"]}
    payloads = dict(empty=b"", bad=b"\1\xff", truncated=b"\2x", overflow=b"\x80"*10,
                    multiple=b"\1\xff\0", good=b"\1a")
    with open("build/proto_diag.tsv") as table:
        for i, (rpc, wire, payload) in enumerate(list(csv.reader(table, delimiter="\t"))[1:]):
            tests[f"pair-{i}"] = rpc, bytes([8 + int(wire)]) + payloads[payload]
    for i, raw in enumerate([b"\0", varint(1 << 32), b"\x80", b"\x0a\x80", b"\x0a\x02x",
                             b"\x12\x01\x12\x00", b"\xfb\x01"*101, b"\x00\x0a\x01\xff"]):
        tests[f"boundary-{i}"] = "Commit", raw
    for i, case in enumerate(field_cases()):
        tests[f"field-{i}"] = case
    if len(tests) != 2522:
        raise ValueError("field or pair coverage changed")
    rng = random.Random(20261215)
    for i in range(2048):
        tests[f"random-{i}"] = rng.choice(list(paths)), rng.randbytes(rng.randrange(1, 25))
    data = "".join(f"{paths.get(rpc, rpc)} {raw.hex()}\n" for rpc, raw in tests.values())

    def run(*args):
        rows = subprocess.check_output(args, input=data, text=True).splitlines()
        if len(rows) != len(tests):
            raise ValueError(f"{args[0]} returned {len(rows)} rows for {len(tests)} inputs")
        return rows

    expected = run(sys.argv[1], "proto-diag")
    actual = run("build/conformance/proto_diag")
    diff = 0
    utf8 = 0
    for name, ref, got in zip(tests, expected, actual):
        if name.startswith("utf8-"):
            if "invalid string value" not in ref:
                raise ValueError(f"{name} did not reach the string decoder")
            utf8 += 1
        if got != ref:
            print(name, ref, got, sep="\n")
            diff += 1
    print(f"{len(tests)} cases, {utf8} invalid strings, {diff} differences")
    if utf8 != 307 or diff:
        raise SystemExit(1)


if __name__ == "__main__":
    schema() if sys.argv[1] == "--schema" else compare()
