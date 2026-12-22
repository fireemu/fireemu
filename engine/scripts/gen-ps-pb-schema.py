#!/usr/bin/env python3
"""Generates the `google.pubsub.v1` wire schema tables under native/pubsub/generated/.

The tables drive the generic protobuf codec in native/pubsub/femu_ps_pb_wire.c. They are derived from the reference's
vendored `pubsub.proto` (crates/fireemu-proto-pubsub/proto) by asking `protoc` for a FileDescriptorSet, so a field
number, type or label is never typed by hand. Every message declared in pubsub.proto is emitted, plus the
`google.protobuf` messages they reach (Timestamp, Duration, FieldMask, Empty, Struct, Value, ListValue).

Each field also carries the names the reference's prost-generated code uses in a decode error (`Topic.name: ...`): the
Rust struct name (heck's UpperCamelCase of the proto name) and the Rust field name (the oneof name for a oneof member).
`encode_order` is prost's field order: ascending by tag, a oneof sitting at its smallest member tag. Whether a
repeated number is written packed is read from the reference's generated Rust (`packed = "false"`), because that is
what decides the reference's bytes.

Outputs:
  native/pubsub/generated/femu_ps_pb_schema.h   message and field indexes
  native/pubsub/generated/femu_ps_pb_schema.c   the tables
  tools/diff-oracle/src/pubsub_pb_types.rs      the proto-name -> prost type list of the differential oracle

Usage: python3 scripts/gen-ps-pb-schema.py [--check] [--reference ~/work/firebase-emulator]
  --check  regenerates into memory and fails if a checked-in file differs.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "native", "pubsub", "generated")
ORACLE_OUT = os.path.join(ROOT, "tools", "diff-oracle", "src", "pubsub_pb_types.rs")

RUST_KEYWORDS = {
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
    "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn", "abstract", "become", "box", "do",
    "final", "macro", "override", "priv", "typeof", "unsized", "virtual", "yield", "try", "gen",
}

# FieldDescriptorProto.Type -> codec kind
KINDS = {1: "DOUBLE", 3: "INT64", 5: "INT32", 8: "BOOL", 9: "STRING", 11: "MESSAGE", 12: "BYTES", 14: "ENUM"}


def read_varint(buf, at):
    value = 0
    shift = 0
    while True:
        byte = buf[at]
        at += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, at


def read_fields(buf):
    """Decodes one protobuf message into a list of (field number, value)."""
    at = 0
    out = []
    while at < len(buf):
        key, at = read_varint(buf, at)
        number, wire = key >> 3, key & 7
        if wire == 0:
            value, at = read_varint(buf, at)
        elif wire == 2:
            length, at = read_varint(buf, at)
            value = buf[at:at + length]
            at += length
        elif wire == 1:
            value = buf[at:at + 8]
            at += 8
        elif wire == 5:
            value = buf[at:at + 4]
            at += 4
        else:
            raise ValueError("unexpected wire type %d in the descriptor set" % wire)
        out.append((number, value))
    return out


def first(fields, number, default=None):
    for n, v in fields:
        if n == number:
            return v
    return default


def every(fields, number):
    return [v for n, v in fields if n == number]


def words(name):
    """Splits an identifier the way the `heck` crate does (prost-build names types and modules with it)."""
    out = []
    for part in name.split("_"):
        if not part:
            continue
        start = 0
        for i in range(len(part) - 1):
            cur, nxt = part[i], part[i + 1]
            if cur.islower() and nxt.isupper():
                out.append(part[start:i + 1])
                start = i + 1
            elif cur.isupper() and nxt.isupper() and i + 2 < len(part) and part[i + 2].islower():
                out.append(part[start:i + 1])
                start = i + 1
        out.append(part[start:])
    return out


def upper_camel(name):
    return "".join(w[0].upper() + w[1:].lower() for w in words(name))


def snake(name):
    return "_".join(w.lower() for w in words(name))


class Message:
    def __init__(self, package, path, raw):
        self.package = package
        self.path = path  # ["Subscription", "AnalyticsHubSubscriptionInfo"]
        self.raw = raw
        self.fields = []
        self.map_entry = False

    @property
    def full_name(self):
        return self.package + "." + ".".join(self.path)

    @property
    def ident(self):
        return "_".join(self.path)

    @property
    def macro(self):
        return "_".join(snake(p).upper() for p in self.path)

    @property
    def rust_name(self):
        return upper_camel(self.path[-1])

    @property
    def rust_path(self):
        root = "pb" if self.package == "google.pubsub.v1" else "prost_types"
        return "::".join([root] + [snake(p) for p in self.path[:-1]] + [self.rust_name])


def collect(package, path, raw, registry):
    fields = read_fields(raw)
    name = first(fields, 1).decode()
    message = Message(package, path + [name], fields)
    options = first(fields, 7)
    if options is not None and first(read_fields(options), 7, 0) == 1:
        message.map_entry = True
    registry["." + message.full_name] = message
    for nested in every(fields, 3):
        collect(package, path + [name], nested, registry)
    return message


def load(reference):
    proto_root = os.path.join(reference, "crates", "fireemu-proto-pubsub", "proto")
    with tempfile.TemporaryDirectory() as tmp:
        desc = os.path.join(tmp, "pubsub.desc")
        subprocess.run(
            ["protoc", "-I", proto_root, "--include_imports", "--descriptor_set_out=" + desc,
             "google/pubsub/v1/pubsub.proto"],
            check=True,
        )
        with open(desc, "rb") as fh:
            data = fh.read()
    generated = os.path.join(reference, "crates", "fireemu-proto-pubsub", "src", "generated", "google.pubsub.v1.rs")
    with open(generated, "r", encoding="utf-8") as fh:
        unpacked = set(re.findall(r'repeated, packed = "false", tag = "\d+"\)\]\s*pub ([a-z0-9_#]+):', fh.read()))
    registry = {"unpacked": unpacked}
    roots = []
    for raw_file in every(read_fields(data), 1):
        file_fields = read_fields(raw_file)
        file_name = first(file_fields, 1).decode()
        package = first(file_fields, 2, b"").decode()
        for raw_message in every(file_fields, 4):
            message = collect(package, [], raw_message, registry)
            if file_name == "google/pubsub/v1/pubsub.proto":
                roots.append(message)
    return registry, roots


def resolve(registry, roots):
    """Fills in the fields of every reachable message; returns the messages in a stable order."""
    unpacked = registry.pop("unpacked")
    ordered = []
    seen = set()
    pending = []

    def visit(message):
        if message.full_name in seen or message.map_entry:
            return
        seen.add(message.full_name)
        ordered.append(message)
        pending.append(message)

    def add_nested(message):
        visit(message)
        prefix = "." + message.full_name + "."
        for key in sorted(registry):
            if key.startswith(prefix) and "." not in key[len(prefix):]:
                add_nested(registry[key])

    for root in roots:
        add_nested(root)
    while pending:
        message = pending.pop(0)
        oneofs = [first(read_fields(o), 1).decode() for o in every(message.raw, 8)]
        for raw_field in every(message.raw, 2):
            f = dict(read_fields(raw_field))
            name = f[1].decode()
            number = f[3]
            label = f[4]
            ftype = f[5]
            proto3_optional = f.get(17, 0) == 1
            field = {
                "name": name,
                "json": f[10].decode(),
                "number": number,
                "oneof": 0,
                "sub": None,
                "rust": ("r#" + name) if name in RUST_KEYWORDS else name,
                "packed": 0,
            }
            if ftype not in KINDS:
                raise ValueError("%s.%s: unsupported field type %d" % (message.full_name, name, ftype))
            field["kind"] = KINDS[ftype]
            target = registry.get(f[6].decode()) if ftype == 11 else None
            if target is not None and target.map_entry:
                entry = {dict(read_fields(x))[3]: dict(read_fields(x)) for x in every(target.raw, 2)}
                if entry[1][5] != 9:
                    raise ValueError("%s.%s: only string map keys are supported" % (message.full_name, name))
                field["card"] = "MAP"
                field["kind"] = KINDS[entry[2][5]]
                if entry[2][5] == 11:
                    field["sub"] = registry[entry[2][6].decode()]
                elif entry[2][5] != 9:
                    raise ValueError("%s.%s: unsupported map value type" % (message.full_name, name))
            elif label == 3:
                field["card"] = "REPEATED"
                field["sub"] = target
                if ftype not in (9, 11, 12) and name not in unpacked:
                    field["packed"] = 1
            elif 9 in f and not proto3_optional:
                field["card"] = "ONEOF"
                field["oneof"] = f[9] + 1
                field["rust"] = oneofs[f[9]]
                field["sub"] = target
            elif ftype == 11 or proto3_optional:
                field["card"] = "OPTIONAL"
                field["sub"] = target
            else:
                field["card"] = "SINGULAR"
            if field["sub"] is not None:
                visit(field["sub"])
            message.fields.append(field)
        group_min = {}
        for field in message.fields:
            if field["oneof"]:
                group_min[field["oneof"]] = min(group_min.get(field["oneof"], field["number"]), field["number"])
        keyed = []
        for index, field in enumerate(message.fields):
            key = group_min[field["oneof"]] if field["oneof"] else field["number"]
            keyed.append((key, field["number"], index))
        message.encode_order = [index for _, _, index in sorted(keyed)]
        message.oneof_count = len(group_min)
    idents = [m.ident for m in ordered]
    if len(set(idents)) != len(idents):
        raise ValueError("message identifiers collide")
    return ordered


HEADER = """/* Generated by scripts/gen-ps-pb-schema.py from the reference's pubsub.proto. Do not edit. */
"""


def render_header(messages):
    out = [HEADER, "#ifndef FEMU_PS_PB_SCHEMA_H\n#define FEMU_PS_PB_SCHEMA_H\n\n#include \"femu_ps_pb_wire.h\"\n\n"]
    out.append("/* Index of each message in `femu_ps_pb_descs`. */\ntypedef enum {\n")
    for message in messages:
        out.append("  FEMU_PS_PB_T_%s,\n" % message.macro)
    out.append("  FEMU_PS_PB_T_COUNT\n} femu_ps_pb_type_t;\n\n")
    out.append("extern const femu_ps_pb_desc_t femu_ps_pb_descs[FEMU_PS_PB_T_COUNT];\n\n")
    for message in messages:
        out.append("/* %s */\n" % message.full_name)
        out.append("#define FEMU_PS_PB_DESC_%s (&femu_ps_pb_descs[FEMU_PS_PB_T_%s])\n" % (message.macro, message.macro))
        if message.fields:
            out.append("enum {\n")
            for index, field in enumerate(message.fields):
                out.append("  FEMU_PS_PB_%s__%s = %d, /* %s %s = %d */\n" % (
                    message.macro, field["name"].upper(), index, field["card"].lower(), field["kind"].lower(),
                    field["number"]))
            out.append("};\n")
        out.append("\n")
    out.append("#endif\n")
    return "".join(out)


def render_source(messages):
    out = [HEADER, "#include \"femu_ps_pb_schema.h\"\n\n"]
    for message in messages:
        if not message.fields:
            continue
        out.append("static const femu_ps_pb_field_t fields_%s[] = {\n" % message.ident)
        for field in message.fields:
            sub = "&femu_ps_pb_descs[FEMU_PS_PB_T_%s]" % field["sub"].macro if field["sub"] is not None else "0"
            out.append("  {%dU, FEMU_PS_PB_KIND_%s, FEMU_PS_PB_CARD_%s, %dU, %dU, \"%s\", \"%s\", \"%s\", %s},\n" % (
                field["number"], field["kind"], field["card"], field["oneof"], field["packed"], field["rust"],
                field["name"], field["json"], sub))
        out.append("};\n")
        out.append("static const uint16_t order_%s[] = {%s};\n\n" % (
            message.ident, ", ".join("%dU" % i for i in message.encode_order)))
    out.append("const femu_ps_pb_desc_t femu_ps_pb_descs[FEMU_PS_PB_T_COUNT] = {\n")
    for message in messages:
        if message.fields:
            out.append("  {\"%s\", \"%s\", fields_%s, order_%s, %dU},\n" % (
                message.full_name, message.rust_name, message.ident, message.ident, len(message.fields)))
        else:
            out.append("  {\"%s\", \"%s\", 0, 0, 0U},\n" % (message.full_name, message.rust_name))
    out.append("};\n")
    return "".join(out)


def render_oracle(messages):
    out = ["// Generated by scripts/gen-ps-pb-schema.py from the reference's pubsub.proto. Do not edit.\n\n"]
    out.append("/// Calls `$m!` with every `proto full name => prost type` pair of the Pub/Sub wire schema.\n")
    out.append("macro_rules! femu_ps_pb_types {\n    ($m:ident) => {\n        $m! {\n")
    for message in messages:
        out.append("            \"%s\" => %s,\n" % (message.full_name, message.rust_path))
    out.append("        }\n    };\n}\n")
    return "".join(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--reference", default=os.path.expanduser("~/work/firebase-emulator"))
    args = parser.parse_args()
    registry, roots = load(args.reference)
    messages = resolve(registry, roots)
    outputs = {
        os.path.join(OUT_DIR, "femu_ps_pb_schema.h"): render_header(messages),
        os.path.join(OUT_DIR, "femu_ps_pb_schema.c"): render_source(messages),
        ORACLE_OUT: render_oracle(messages),
    }
    stale = False
    for path, text in outputs.items():
        if args.check:
            with open(path, "r", encoding="utf-8") as fh:
                if fh.read() != text:
                    print("stale: " + os.path.relpath(path, ROOT), file=sys.stderr)
                    stale = True
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
    if stale:
        sys.exit(1)
    if not args.check:
        print("generated %d messages, %d fields" % (len(messages), sum(len(m.fields) for m in messages)))


if __name__ == "__main__":
    main()
