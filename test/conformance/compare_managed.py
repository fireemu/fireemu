"""Compare pure managed export APIs with goleveldb, protoc and Firebase fixtures."""
import base64
import csv
import io
import json
from pathlib import Path
import subprocess
import sys

DRIVER = "build/conformance/managed_driver"
JOURNAL = "build/conformance/managed-journal"
PROTO = "test/conformance/managed.proto"
META = "all_namespaces/all_kinds/all_namespaces_all_kinds.export_metadata"


def run(*args, data):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True).stdout


def records(data):
    return [base64.b64decode(line, validate=True)
            for line in run(JOURNAL, data=data).splitlines()]


def encode(kind, text):
    return run("protoc", "--encode=" + kind, PROTO, data=text.encode())


def check(kind, data, expected):
    # Compare canonical text, independent of wire field order.
    cmd = ("protoc", "--decode=" + kind, PROTO)
    if run(*cmd, data=data) != run(*cmd, data=encode(kind, expected)):
        raise ValueError(f"{kind} differs from the input projection")


def entity(database, path, text=None):
    parts = path.split("/")
    elements = [f'Element {{ type:"{c}" name:"{n}" }}'
                for c, n in zip(parts[::2], parts[1::2])]
    db = '' if database == "(default)" else f'database_id:"{database}"'
    result = (f'key {{ app:"demo" path {{ {" ".join(elements)} }} {db} }} '
              f'entity_group {{ {elements[0]} }}')
    if text is not None:
        result += (' raw_property { name:"text" multiple:false '
                   'value { string_value:"' + text + '" } }')
    return result


def compare(size, database, path):
    db = {"default": "(default)", "named": "other"}[database]
    key = {"root": "c/d", "nested": "c/d/e/f"}[path]
    # Keep all enclosing protobuf length prefixes in the same varint range.
    overhead = len(encode("EntityProto", entity(db, key, "x" * 30000))) - 30000
    room = 32768 - 7 - overhead
    length = {"empty": 0, "small": 5, "exact": room, "pad": room - 3,
              "split": room + 1, "multi": 70000}[size]
    text = "x" * length
    stream = io.BytesIO(run(DRIVER, "encode", db, key, data=text.encode()))
    overall, partition, output = [stream.read(int(stream.readline())) for _ in range(3)]
    if stream.read():
        raise ValueError("unexpected additional export files")
    first, second = records(output)
    check("EntityProto", first, entity(db, key, text))
    check("EntityProto", second, entity(db, "c/end"))
    prefix, entry = records(overall)
    if prefix != b"3":
        raise ValueError("unexpected overall metadata version")
    check("Overall", entry, 'entry { key { kind:2 namespace:3 } '
          f'file:"{META}" documents:2 size:{len(first) + len(second)} }}')
    check("Partition", partition, 'header { name:"run" start:1 end:2 } '
          'body { kind:"__all__" output:"output-0" schema { kind:"__all__" } version:0 }')


def no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def loads_strict(text):
    return json.loads(text, object_pairs_hook=no_duplicate_keys)


def official(root, name, count):
    directory = root / name / "firestore_export"
    metadata = directory / META
    overall = (directory / "firestore_export.overall_export_metadata").read_bytes()
    if int(run(DRIVER, "overall", data=overall)) != count:
        raise ValueError(f"{name}: incorrect document count")
    run(DRIVER, "partition", data=metadata.read_bytes())
    data = (metadata.parent / "output-0").read_bytes()
    docs = records(data)
    header, *values = run(DRIVER, "output", data=data).splitlines()
    if len(docs) != count or list(map(int, header.split())) != [count, sum(map(len, docs))]:
        raise ValueError(f"{name}: incomplete import")

    # Rust fireemu b36fa01dd exec --import, GET each path in protoc EntityProto
    # journal order. Keep typed fields, omit server-generated document times.
    expected = loads_strict(Path(__file__).with_name("managed_imports.json").read_text())[name]
    if len(expected) != count or len(values) != 4 * count:
        raise ValueError(f"{name}: incomplete decoded document inventory")
    for index, (project, database, path, fields) in enumerate(expected):
        want = [{"stringValue": s} for s in (project, database, path)] + [fields]
        actual = [loads_strict(v) for v in values[4 * index:4 * index + 4]]
        # Preserve signed zero and distinguish booleans from integers.
        if json.dumps(actual, sort_keys=True) != json.dumps(want, sort_keys=True):
            raise ValueError(f"{name}: decoded document {index} ({path}) differs from Rust")


def main():
    if len(sys.argv) != 2 or not sys.argv[1]:
        raise SystemExit("Set FEMU_REFERENCE_REPO to the Rust checkout")
    root = Path(sys.argv[1]) / "crates/fireemu/tests/fixtures/export"
    official(root, "official-firestore-values", 10)
    official(root, "official-multiproduct", 30)
    with open("verification/pict/managed-journal.tsv", newline="") as table:
        rows = list(csv.DictReader(table, delimiter="\t"))
    if len(rows) != 13:
        raise ValueError("unexpected managed journal matrix size")
    for row in rows:
        compare(row["Size"], row["Database"], row["Path"])
    print(f"managed export: {len(rows)} exports, {2 * len(rows)} entities, "
          f"2 official imports (40 documents), {len(rows)+2} cases, 0 differences")


if __name__ == "__main__":
    main()
