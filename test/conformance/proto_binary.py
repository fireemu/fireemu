#!/usr/bin/env python3
"""Official conformance pipe adapter. Only descriptor generation imports Google's Python library."""
import csv
import ctypes as c
import json
import sys
from pathlib import Path


def schema(path):
    from google.protobuf.descriptor_pb2 import FileDescriptorSet
    result = {}
    maps = []

    def visit(prefix, message):
        name = prefix + "." + message.name
        fields = result[name] = {}
        if message.options.map_entry:
            maps.append(name)
        for f in message.field:
            repeated = f.label == f.LABEL_REPEATED
            packed = repeated and (not f.options.HasField("packed") or f.options.packed)
            group = f.oneof_index + 1 if f.HasField("oneof_index") else 0
            fields[f.number] = [f.type, f.type_name, repeated, packed, group]
        for child in message.nested_type:
            visit(name, child)

    for file in FileDescriptorSet.FromString(Path(path).read_bytes()).file:
        for msg in file.message_type:
            visit("." + file.package, msg)
    print(json.dumps([result, maps]))


if sys.argv[1:2] == ["--schema"]:
    schema(sys.argv[2])
    sys.exit()


class Atom(c.Structure):
    _fields_ = [("bits", c.c_uint64), ("tag", c.c_uint32), ("start", c.c_uint32),
                ("end", c.c_uint32), ("wire", c.c_uint8)]


lib = c.CDLL("./wire.so")
lib.femu_pb_read_atom.argtypes = [c.c_char_p, c.c_uint32, c.c_uint32, c.c_uint8, c.POINTER(Atom)]


class Field(c.Structure):
    _fields_ = [("tag", c.c_uint32), ("child", c.c_uint32), ("kind", c.c_uint8),
                ("wire", c.c_uint8), ("group", c.c_uint8), ("repeated", c.c_bool),
                ("packed", c.c_bool), ("map", c.c_bool)]


lib.femu_pb_transcode.argtypes = [c.POINTER(Field), c.c_uint32, c.c_char_p, c.c_uint32, c.c_void_p, c.c_uint32]
ROOT = "protobuf_test_messages.proto3.TestAllTypesProto3"


def atoms(data, wire=255):
    pos = 0
    while pos < len(data):
        a = Atom()
        if not lib.femu_pb_read_atom(data, len(data), pos, wire, c.byref(a)):
            raise ValueError("invalid wire field")
        yield a.tag, a.wire, data[a.start:a.end] if a.wire in (2, 3) else a.bits, data[pos:a.end]
        pos = a.end


def varint(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def blob(tag, value):
    return varint(tag * 8 + 2) + varint(len(value)) + value


def wire_type(kind):
    if kind in (1, 6, 16):
        return 1
    if kind in (2, 7, 15):
        return 5
    return 2 if kind in (9, 11, 12) else 0


def descriptors():
    tables, maps = json.loads(Path("schema.json").read_text())
    offsets = {}
    count = 1
    for name, fields in tables.items():
        offsets[name] = count
        count += len(fields) + 1
    schema = (Field * count)()
    for name, fields in tables.items():
        for i, (tag, (kind, child, repeated, packed, group)) in enumerate(fields.items(), offsets[name]):
            wire = wire_type(kind)
            schema[i] = Field(int(tag), offsets.get(child, 0), kind, wire, group, repeated,
                              packed and wire != 2, child in maps)
    return schema, offsets["." + ROOT]


FIELDS, INDEX = descriptors()


def transcode(data, capacity=None):
    if capacity is None:
        capacity = min(64 << 20, 1024 + 6 * len(data))
    output = c.create_string_buffer(capacity)
    size = lib.femu_pb_transcode(FIELDS, INDEX, data, len(data), output, capacity)
    if size == -1:
        raise ValueError("invalid protobuf")
    if size < 0:
        raise MemoryError("codec resource bound")
    return output.raw[:size]


def respond(data):
    req = {tag: value for tag, _, value, _ in atoms(data)}
    if req.get(4) == b"conformance.FailureSet":
        return blob(3, b"")
    if req.get(4) != ROOT.encode():
        return blob(5, b"Only TestAllTypesProto3 is supported")
    if 1 not in req or req.get(3) != 1:
        return blob(5, b"JSON, text and JSPB require separate format codecs")
    try:
        return blob(3, transcode(req[1]))
    except ValueError as error:
        return blob(1, str(error).encode())
    except MemoryError as error:
        return blob(2, str(error).encode())


def checks():
    def number(tag, n):
        return varint(tag * 8) + varint(n)

    def entry(key, value):
        return blob(56, number(1, key) + number(2, value))

    unknown = bytes.fromhex("fb010801fc01")
    nested = blob(112, number(1, 2))
    def exact(data, expected):
        assert transcode(data, len(expected)) == expected
        if expected:
            try:
                transcode(data, len(expected) - 1)
            except MemoryError:
                return
            raise AssertionError("insufficient output capacity accepted")

    with Path("proto_binary.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            tag, wire, raw, canonical = {
                "int32": (31, 0, varint(0x80000000), varint(2**64 - 2**31)),
                "bool": (43, 0, b"\x02", b"\x01"),
                "fixed32": (37, 5, b"1234", b"1234"),
                "fixed64": (38, 1, b"12345678", b"12345678"),
                "sint64": (36, 0, varint(2**64 - 1), varint(2**64 - 1)),
            }[row["Type"]]
            single = varint(tag * 8 + wire) + raw
            data = {"packed": blob(tag, raw * 2), "unpacked": single * 2, "mixed": single + blob(tag, raw)}[row["Form"]]
            if row["Group"] == "before":
                data = unknown + data
            if row["Group"] == "after":
                data += unknown
            exact(data, blob(tag, canonical * 2) + (unknown if row["Group"] != "absent" else b""))
    deep = b""
    for _ in range(100):
        deep = blob(27, deep)
    # One node per packed element, including zero-valued elements.
    full = blob(31, bytes(65536))
    assert transcode(full) == full
    try:
        transcode(blob(31, bytes(65537)))
    except MemoryError:
        pass
    else:
        raise AssertionError("node limit not enforced")
    for data, expected in [
        (deep, deep),
        (number(21, 0x80000000), number(21, 2**64 - 2**31)),
        (number(1, 0x7fffffff), number(1, 0x7fffffff)),
        (number(2, 127) + number(1, 128), number(1, 128) + number(2, 127)),
        (blob(14, b"x"), blob(14, b"x")),
        (blob(69, blob(1, b"k") + blob(2, b"a")) + blob(69, blob(1, b"k") + blob(2, b"b")),
         blob(69, blob(1, b"k") + blob(2, b"b"))),
        (number(1, 0xffffffff), number(1, 2**64 - 1)),
        (number(3, 2**32), b""),
        (number(13, 7), number(13, 1)),
        (number(31, 1) + blob(31, b"\x02"), blob(31, b"\x01\x02")),
        (blob(89, b"\x01\x02"), number(89, 1) + number(89, 2)),
        (nested + blob(112, b""), nested),
        (nested + number(111, 0) + blob(112, b""), blob(112, b"")),
        (entry(7, 1) + entry(7, 2), entry(7, 2)),
        (unknown, unknown),
        (b"\x5d\0\0\0\x80", b"\x5d\0\0\0\x80"),
    ]:
        exact(data, expected)
    # Regression: large repeated field and map with duplicate keys stay byte-exact and linear-time.
    rep_big = b"".join(number(31, i & 127) for i in range(4000))
    assert transcode(rep_big) == blob(31, bytes(i & 127 for i in range(4000)))
    map_dup = b"".join(entry(i % 1000, i + 1) for i in range(4000))
    expected_map = b"".join(entry(k, 3000 + k + 1) for k in range(1000))
    assert transcode(map_dup) == expected_map
    for data in [blob(27, deep), b"\x5d123", b"\x80", blob(14, b"\xff"), blob(31, b"\x80"), unknown[:-1], b"\x0c", b"\x5d\0"]:
        try:
            transcode(data)
        except ValueError:
            continue
        raise AssertionError(data)


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        checks()
        sys.exit()
    while header := sys.stdin.buffer.read(4):
        size = int.from_bytes(header, "little")
        if len(header) != 4 or size > 64 * 1024 * 1024:
            raise SystemExit("invalid frame size")
        data = sys.stdin.buffer.read(size)
        if len(data) != size:
            raise SystemExit("truncated frame")
        reply = respond(data)
        sys.stdout.buffer.write(len(reply).to_bytes(4, "little") + reply)
        sys.stdout.buffer.flush()
