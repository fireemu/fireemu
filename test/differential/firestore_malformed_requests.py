"""Compare how both servers refuse gRPC messages that do not decode, for every Firestore RPC and each kind of damage.

The reference decodes the whole message before anything else, so the status and the text depend on the message alone.
"""
import argparse
import concurrent.futures
import struct
import subprocess
import urllib.parse
from pathlib import Path

from firestore_grpc_kindless_list import lf, vf
from firestore_oneof import server

DATABASE = "projects/demo-oneof/databases/(default)"
DATA = "GetDocument ListDocuments UpdateDocument DeleteDocument BatchGetDocuments BeginTransaction Commit Rollback RunQuery " \
       "ExecutePipeline RunAggregationQuery PartitionQuery Write Listen ListCollectionIds BatchWrite CreateDocument"
OPERATIONS = "ListOperations GetOperation DeleteOperation CancelOperation"
ADMIN = "CreateIndex ListIndexes GetIndex DeleteIndex GetField UpdateField ListFields ExportDocuments ImportDocuments " \
        "BulkDeleteDocuments CreateDatabase GetDatabase ListDatabases UpdateDatabase DeleteDatabase"
DAMAGE = {
    "wrong wire type": vf(1, 1),
    "cut string": b"\x0a\x05a",
    "cut tag": b"\x80",
    "overlong length": b"\x0a" + b"\xff" * 10 + b"\x01",
}
SELECTOR = lf(2, lf(2, "c"))
CUT_FILTER = b"\x1a\x01\x80"
NEAREST = b"\x4a\x00"
TARGETS = {
    "filter before nearest": SELECTOR + CUT_FILTER + NEAREST,
    "filter after nearest": SELECTOR + NEAREST + CUT_FILTER,
    "filter with a wrong wire type": SELECTOR + b"\x18\x01",
    "cut nearest": SELECTOR + b"\x4a\x7f",
}


def cases():
    services = (("google.firestore.v1.Firestore", DATA), ("google.longrunning.Operations", OPERATIONS),
                ("google.firestore.admin.v1.FirestoreAdmin", ADMIN))
    for service, names in services:
        for name in names.split():
            for damage, message in DAMAGE.items():
                yield f"{service}/{name}", damage, message
    for name, query in TARGETS.items():
        yield "google.firestore.v1.Firestore/Listen", name, \
            lf(1, DATABASE) + lf(2, lf(2, lf(1, DATABASE + "/documents") + lf(2, query)) + vf(5, 2))
    # A map entry is read without a look at its wire type.
    yield "google.firestore.v1.Firestore/BatchWrite", "labels as a number", lf(1, DATABASE) + vf(3, 1)


def call(host, rpc, message):
    reply = subprocess.run(
        ["curl", "-sv", "--max-time", "20", "--http2-prior-knowledge", "-H", "content-type: application/grpc", "-H", "te: trailers",
         "-H", "authorization: Bearer owner", "--data-binary", "@-", "-o", "/dev/null",
         "http://" + str(host).removeprefix("http://") + "/" + rpc],
        input=b"\0" + struct.pack(">I", len(message)) + message, capture_output=True, check=False)
    lines = reply.stderr.decode("latin1").splitlines()
    return tuple(sorted(urllib.parse.unquote(line[2:].strip()) for line in lines if line.startswith("< grpc-")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    rows = list(cases())
    for profile in ("emulator", "strict"):
        answers = []
        for executable, reference in ((args.native, False), (args.reference, True)):
            with server(executable.resolve(), profile, reference) as host, concurrent.futures.ThreadPoolExecutor(4) as pool:
                answers.append(list(pool.map(lambda row: call(host, row[0], row[2]), rows)))
        for (rpc, damage, _), native, expected in zip(rows, *answers):
            assert "grpc-status: 13" in expected, (profile, rpc, damage, expected)
            assert native == expected, (profile, rpc, damage, native, expected)
        print(f"{profile}: {len(rows)} malformed requests refused alike")


if __name__ == "__main__":
    main()
