"""Exercise the Firestore stream kernels with shared Write, Listen, and WebChannel cases."""

import csv
import ctypes as c
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BOOL, SIZE, U8, U32, U64, I32 = c.c_bool, c.c_size_t, c.c_uint8, c.c_uint32, c.c_uint64, c.c_int32


def check(lib):
    def bind(name, result, *args):
        fun = getattr(lib, "femu_fs_" + name)
        fun.argtypes = list(args)
        fun.restype = result
        return fun

    terminal = bind("write_terminal", U32, BOOL, BOOL, SIZE, SIZE, SIZE)
    handshake = bind("write_handshake", U32, SIZE, SIZE, SIZE, SIZE)
    ack = bind("write_ack", U32, SIZE, SIZE, SIZE)
    resume = bind("listen_resume", U32, BOOL, BOOL, BOOL, BOOL)
    marker = bind("listen_marker", U32, BOOL, BOOL, BOOL, BOOL, BOOL)
    departure = bind("listen_departure", U32, BOOL, BOOL, BOOL, SIZE)
    request = bind("wc_request", U32, BOOL, U32, BOOL, BOOL)
    documents = bind("wc_documents", U32, BOOL, SIZE, BOOL, SIZE, BOOL)
    payload = bind("wc_payload", BOOL, U32, U8, SIZE, SIZE)
    append = bind("wc_append_id", BOOL, c.POINTER(I32), SIZE, c.POINTER(SIZE), I32)
    defaults = bind("wc_defaults", BOOL, U64, U64, SIZE, BOOL, c.POINTER(BOOL), c.POINTER(BOOL))
    with (ROOT / "verification/pict/fs-grpc-stream-policy.tsv").open() as table:
        total = 0
        for row in csv.DictReader(table, delimiter="\t"):
            def expect(key, actual, expected):
                if actual != expected:
                    raise AssertionError((row, key, actual, expected))

            total += 1
            web = row["Web"] == "1"
            strict = row["Strict"] == "1"
            opened = row["Open"] == "1"
            database = row["Database"]
            identifier = int(row["ID"])
            token = int(row["Token"])
            writes = int(row["Body"] != "empty")
            missing = opened and not web and row["Body"] == "missing"
            db_len = int(database == "string")
            first_token = not opened and token > 0 and not identifier and not writes
            expect("terminal", terminal(opened, missing, identifier, token, writes), 2 if missing else 1 if first_token else 0)
            expected = 1 if not db_len else 2 if identifier else 3 if token else 4 if writes else 0
            expect("opening", handshake(db_len, identifier, token, writes), expected)
            expected = 1 if db_len or identifier else 0 if not token else 3 if token == 16 else 2
            expect("ack", ack(db_len, identifier, token), expected)

            docs = row["Documents"] == "1"
            time = row["ResumeTime"] == "1"
            readable = row["Readable"] == "1"
            paths = int(row["Projected"])
            expected = 4 if time and not token else 1 if web else 2 if docs and token else 3 if token else 0
            expect("resume", resume(web, docs, bool(token), time), expected)
            for skip in (False, True):
                changed = (web or docs) and skip
                existence = not web and not docs and bool(token or time)
                expect("marker", marker(web, docs, skip, bool(token), time), 1 if changed else 2 if existence else 0)
            for select in (False, True):
                expected = 1 if not readable else 2 if not docs and (select or paths) else 3
                expect("departure", departure(readable, docs, select, paths), expected)

            add = row["Target"] in ("add", "both")
            remove = row["Target"] in ("remove", "both")
            valid = database != "other" and add != remove
            expected = 0 if not valid else 2 if add else 3
            expect("arm", request(database != "absent", 4 if db_len else 0, add, remove), expected)
            count, wire = int(row["Count"]), int(row["Wire"])
            for string in (False, True):
                expected = 0 if count > 0 and string else 3
                expect("documents", documents(True, 1, True, count, string), expected)
            for shape in [(False, 1, True), (True, 0, True), (True, 2, True), (True, 1, False)]:
                expect("documents shape", documents(*shape, 2, True), 3)
            for field in range(8):
                for consumed in (count, count + 1):
                    expected = field in (2, 3, 4, 5, 6) and wire == 2 and consumed == count
                    expect("payload", payload(field, wire, consumed, count), expected)
            for kind in range(7):
                show_type, show_count = BOOL(), BOOL()
                expect("type", defaults(kind, 5, count, strict, c.byref(show_type), c.byref(show_count)), kind < 5)
                expect("enum", show_type.value, bool(kind) or not strict)
                expect("ids", show_count.value, bool(count) or not strict)
            ids = (I32 * 128)(*range(128))
            length = SIZE(count)
            expect("append", append(ids, 128, c.byref(length), -1), count < 128)
            expect("length", length.value, count + int(count < 128))
            expect("untouched", list(ids), [-1 if i == count else i for i in range(128)])
    if not total:
        raise AssertionError("Empty stream PICT table")
    print(f"Firestore gRPC stream policy passed {total} PICT rows")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        library = Path(tmp) / "streams.so"
        compiler = shlex.split(os.environ.get("CC", "cc"))
        flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
        headers = [f"native/services/femu_fs_{name}_policy.h" for name in ("write", "listen", "wc")]
        subprocess.run([
            *compiler, *flags, "-std=c11", "-O2", "-Inative/runtime", "-Dstatic=", "-Dinline=",
            "-x", "c", *headers, "-o", str(library),
        ], cwd=ROOT, check=True)
        check(c.CDLL(str(library)))


if __name__ == "__main__":
    main()
