"""Compare Firestore's wire dispatch against the field lists accepted by its service decoders."""

import csv
import ctypes
from itertools import product
import os
from pathlib import Path
import random
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]

# Each message maps to its length-delimited fields and its varint fields, respectively.
SCHEMA = {
    "collectionIds": ([1, 3, 4], [2]),
    "partition": ([1, 2, 4, 6], [3, 5]),
    "documents": ([1, 2, 4, 6, 7, 8, 10], [3, 12]),
    "batchWrite": ([1, 2, 3], []),
    "get": ([1, 2, 3, 5], []),
    "create": ([1, 2, 3, 4, 5], []),
    "update": ([1, 2, 3, 4], []),
    "transaction": ([1, 2], []),
    "commit": ([1, 2, 3], []),
    "batchGet": ([1, 2, 3, 4, 5, 7], []),
    "query": ([1, 2, 5, 6, 7, 10], []),
    "aggregate": ([1, 2, 4, 5, 6, 8], []),
    "write": ([1, 2, 3, 4], []),
    "listen": ([1, 2], [3]),
    "target": ([2, 3, 4, 11], [5, 6]),
    "targetChange": ([3, 4, 6], [1, 2]),
    "documentChange": ([1], [5, 6]),
    "documentDelete": ([1, 4], [6]),
    "documentRemove": ([1, 4], [2]),
}


def check(lib):
    def bind(name, result, *extra):
        func = getattr(lib, "femu_fs_grpc_" + name)
        func.restype = result
        func.argtypes = [ctypes.c_uint32, ctypes.c_uint8, *extra]
        return func

    strict = {"collectionIds": "collection_ids", "partition": "partition", "documents": "documents", "batchWrite": "batch_write"}
    direct = {"get": "get", "batchGet": "batch_get", "query": "query", "aggregate": "aggregate"}
    ranges = {"transaction": 2, "commit": 3, "create": 5, "update": 4, "write": 4}
    tagged = {"listen": "listen", "target": "target", "targetChange": "target_change", "documentChange": "document_change"}
    accepted = {k: bind(v + "_wire", ctypes.c_bool) for k, v in strict.items()}
    selected = {k: bind(v + "_field", ctypes.c_bool) for k, v in direct.items()}
    tags = {k: bind(v + "_field", ctypes.c_uint32) for k, v in tagged.items()}
    contiguous = bind("range_field", ctypes.c_bool, ctypes.c_uint32)
    removal = bind("removal_field", ctypes.c_uint32, ctypes.c_bool)

    def test(name, field, wire):
        strings, numbers = SCHEMA[name]
        match = (field in strings and wire == 2) or (field in numbers and wire == 0)
        if name in accepted:
            # A wrong wire type fails these four decoders only for a known field number.
            expected = match or (field not in strings and field not in numbers)
            actual = accepted[name](field, wire)
        elif name in selected:
            expected = match
            actual = selected[name](field, wire)
        elif name in ranges:
            expected = match
            actual = contiguous(field, wire, ranges[name])
        elif name in tags:
            expected = field if match else 0
            actual = tags[name](field, wire)
        else:
            expected = field if match else 0
            actual = removal(field, wire, name == "documentDelete")
        if actual != expected:
            raise AssertionError((name, field, wire, actual, expected))

    # The checked-in table covers all pairs and mandatory cases. Complete the Cartesian product here to avoid a PICT invocation per triple in the table checker.
    missing = set(product(SCHEMA, [*range(14), 0xFFFFFFFF], [*range(8), 0xFF]))
    total = len(missing)
    with (ROOT / "verification/pict/fs-grpc-wire-selection.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            name = row["Message"]
            field = 0xFFFFFFFF if row["Field"] == "max" else int(row["Field"])
            wire = 0xFF if row["Wire"] == "max" else int(row["Wire"])
            case = (name, field, wire)
            if case not in missing:
                raise AssertionError(f"Duplicate or out-of-range PICT row {case}")
            test(*case)
            missing.remove(case)
    if len(missing) == total:
        raise AssertionError("Empty wire PICT table")
    for case in sorted(missing):
        test(*case)
    rng = random.Random(1206)
    names = list(SCHEMA)
    for i in range(1_000_000):
        test(rng.choice(names), rng.getrandbits(32 if i % 5 == 0 else 4), rng.getrandbits(8 if i % 7 == 0 else 2))
    print(f"Firestore gRPC wire selection passed all {total} triples including {total - len(missing)} PICT rows and 1,000,000 random cases")


def main():
    # Export only the inline kernels from this one header into a temporary test library.
    with tempfile.TemporaryDirectory() as tmp:
        library = Path(tmp) / "fields.so"
        compiler = shlex.split(os.environ.get("CC", "cc"))
        flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
        subprocess.run([
            *compiler, *flags, "-std=c11", "-O2", "-Inative/runtime", "-Dstatic=", "-Dinline=",
            "-x", "c", "native/services/femu_fs_grpc_fields.h", "-o", str(library),
        ], cwd=ROOT, check=True)
        check(ctypes.CDLL(str(library)))


if __name__ == "__main__":
    main()
