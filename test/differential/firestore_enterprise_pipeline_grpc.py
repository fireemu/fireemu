import argparse
import csv
import json
import pathlib
import struct
import subprocess
import tempfile
import time
import urllib.request

import firestore_enterprise_pipeline_remove as removal
import firestore_enterprise_pipeline_sort as sorting
import firestore_enterprise_pipeline_grpc_transactions as transactions


def varint(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def field(n, data):
    return varint(n * 8 + 2) + varint(len(data)) + data


def stage(name, args):
    return field(1, name.encode()) + b''.join(field(2, arg) for arg in args)


def request_bytes(kind, row=None):
    collection = stage('collection', [field(5, b'/wide' if kind.startswith('Width') else b'/items')])
    stages = [] if kind == "NoStages" else [collection]
    if kind == "Remove" and "Between" in row:
        def drop(key):
            return stage("remove_fields", [field(19, key.encode())])

        def order(key, direction):
            def entry(name, value):
                return field(1, field(1, name) + field(2, value))
            fields = entry(b"direction", field(17, direction.encode())) + entry(b"expression", field(19, key.encode()))
            return stage("sort", [field(6, fields)])

        stages.extend(removal.chain(row, drop, lambda n: stage("offset", [b"\x10" + varint(n)]),
                                    stage("limit", [b"\x10\x01"]), order))
    elif kind == "Remove":
        remove = stage("remove_fields", [field(19, k.encode()) for k in removal.paths(row)])
        stages.extend(removal.plan(row, remove, stage("offset", [b"\x10\x01"]), stage("offset", [b"\x10\x02"])))
    elif row is not None:
        def entry(key, value):
            return field(1, field(1, key) + field(2, value))
        def argument(name, direction):
            fields = entry(b"direction", field(17, direction.encode())) + entry(b"expression", field(19, name.encode()))
            return field(6, fields)
        ordering = stage("sort", [argument(*key) for key in sorting.keys(row)])
        project = stage("select", [field(6, entry(b"v", field(19, b"v")))])
        offset = stage("offset", [b"\x10\x01"])
        limit = stage("limit", [b"\x10\x01"])
        plans = {"full": [ordering], "window": [offset, ordering, limit], "after": [ordering, offset],
                 "projected": [project, ordering], "projectLast": [ordering, project],
                 "singleton": [limit, ordering], "empty": [stage("offset", [b"\x10\x04"]), ordering]}
        stages.extend(plans[row["Plan"]])
    elif kind == 'EmptyThenLimit':
        stages.append(stage('select', [field(6, b'')]))
        stages.append(stage('limit', [b'\x10\x01']))
    elif kind.startswith('Width'):
        count = 66 if kind == 'Width66' else 65
        entries = []
        for i in range(count):
            alias = ('__x__' if kind == 'WidthReserved' and i == 0 else 'plain' if kind == 'WidthPlainOther' and i == 0 else f'a{i:02d}').encode()
            entries.append(field(1, field(1, alias) + field(2, field(19, b'i'))))
        stages.append(stage('select', [field(6, b''.join(entries))]))
    elif kind == 'SelectTwo':
        entries = []
        for alias in (b'first', b'second'):
            entries.append(field(1, field(1, alias) + field(2, field(19, b'v'))))
        stages.append(stage('select', [field(6, b''.join(entries))]))
    elif kind in ('Select', 'SelectQuoted') or kind.startswith('SelectDepth'):
        entry = field(1, b'out') + field(2, field(19, b'`v`' if kind == 'SelectQuoted' else b'v'))
        stages.append(stage('select', [field(6, field(1, entry))]))
    elif kind.startswith('Offset'):
        amount = int(kind[6:]) % (1 << 64)
        stages.append(stage('offset', [b'\x10' + varint(amount)]))
    elif kind.startswith('Limit'):
        n = (1 << 63) if kind == 'LimitMin' else ((1 << 64) - 1) if kind == 'LimitNegative' else 0 if kind == 'LimitZero' else 100000000000000 if kind == 'LimitHuge' else (1 << 63) - 1 if kind == 'LimitMax' else 1
        stages.append(stage('limit', [b'\x10' + varint(n)]))
    pipeline = b''.join(field(1, item) for item in stages)
    return field(1, b'projects/demo-pipeline/databases/(default)') + field(2, field(1, pipeline))


def read_varint(data, offset):
    result = shift = 0
    while True:
        byte = data[offset]; offset += 1
        result |= (byte & 127) << shift
        if byte < 128: return result, offset
        shift += 7

def fields(data):
    result = []
    offset = 0
    while offset < len(data):
        tag, offset = read_varint(data, offset)
        assert tag & 7 == 2
        length, offset = read_varint(data, offset)
        result.append((tag >> 3, data[offset:offset + length]))
        offset += length
    return result

def run(binary, reference, profile, kind, collection, caller, clock="2026-08-29T12:01:00Z", row=None):
    with tempfile.TemporaryDirectory() as tmp:
        cfg = pathlib.Path(tmp) / 'config.json'
        ready = pathlib.Path(tmp) / 'ready'
        cfg.write_text(json.dumps({'schemaVersion': 1, 'profile': profile, 'daemon': {'clockStart': clock}, 'firestore': {'edition': 'enterprise', 'apiMode': 'native'}}))
        cmd = [str(binary), 'up', '--only', 'firestore', '--project', 'demo-pipeline', '--ready-file', str(ready), '--owner-stdin', '--http-port', '0', '--firestore-port', '0', '--config', str(cfg)]
        if reference: cmd += ['--ui-port', '0', '--hub-port', '0', '--logging-port', '0']
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if ready.exists(): break
                if child.poll() is not None:
                    raise AssertionError((binary, child.returncode))
                time.sleep(.02)
            host = json.loads(ready.read_text())['environment']['FIRESTORE_EMULATOR_HOST']
            documents = ([] if collection == 'Empty' else [('a', 2)] if collection == 'One' else [('a', 2), ('b', 1)])
            if kind == "SortName":
                documents.extend([("aa", 4), ("z", 3)])
            for name, n in documents:
                url = 'http://' + host + '/v1/projects/demo-pipeline/databases/(default)/documents/items/' + name
                if kind == "Remove":
                    doc = removal.document(n)
                elif kind == "SortName" and row["Field"] in ("mixed", "tie", "name", "three") and n <= 2:
                    # One field per document keeps protobuf map iteration order out of the byte comparison.
                    doc = {"fields": {"group": {"integerValue": "1"}}}
                elif 'Depth' in kind:
                    depth = int(kind.split('Depth')[1])
                    nested = {'stringValue': 'leaf'}
                    for _ in range(depth): nested = {'mapValue': {'fields': {'x': nested}}}
                    doc = {'fields': {'v': nested}}
                else:
                    doc = {'fields': {'v': ({'stringValue': 'x' * (600 * 1024)} if kind in ('CollectionLarge', 'TransactionsLarge') else {'integerValue': str(n)})}}
                body = json.dumps(doc).encode()
                req = urllib.request.Request(url, data=body, method='PATCH', headers={'Content-Type': 'application/json', 'Authorization': 'Bearer owner'})
                with urllib.request.urlopen(req, timeout=5) as response: assert response.status == 200
            if kind.startswith("Transactions"):
                return transactions.compare(host, tmp, profile, kind == "TransactionsLarge", field, varint, stage, fields)
            msg = request_bytes(kind, row)
            frame = struct.pack('>BI', 0, len(msg)) + msg
            headers = pathlib.Path(tmp) / 'headers'
            body = pathlib.Path(tmp) / 'body'
            subprocess.run(['curl', '-sS', '--http2-prior-knowledge', '--max-time', '10', '-D', str(headers), '-o', str(body), '-H', 'content-type: application/grpc', '-H', 'te: trailers', *(['-H', 'Authorization: Bearer owner'] if caller == 'Owner' else []), '--data-binary', '@-', 'http://' + host + '/google.firestore.v1.Firestore/ExecutePipeline'], input=frame, check=True)
            header_lines = headers.read_text().splitlines()
            status = next((line.split(':', 1)[1].strip() for line in header_lines if line.lower().startswith('grpc-status:')), None)
            message = next((line.split(':', 1)[1].strip() for line in header_lines if line.lower().startswith('grpc-message:')), '')
            if kind == "NoStages":
                metadata = [line for line in header_lines if line.lower().startswith(("fireemu-code:", "grpc-status-details-bin:"))]
                return (status, message, metadata), body.read_bytes()
            return (status, message), body.read_bytes()
        finally:
            child.stdin.close()
            try: child.wait(5)
            except subprocess.TimeoutExpired: child.terminate(); child.wait(5)


parser = argparse.ArgumentParser()
parser.add_argument('native', type=pathlib.Path)
parser.add_argument('reference', type=pathlib.Path)
parser.add_argument("--offset-only", action="store_true")
parser.add_argument("--remove-only", action="store_true")
parser.add_argument("--sort-name-only", action="store_true")
args = parser.parse_args()
if args.remove_only:
    for profile in ("emulator", "strict"):
        for kind in ("Transactions", "TransactionsLarge"):
            ref = run(args.reference.resolve(), True, profile, kind, "Many", "Owner")
            got = run(args.native.resolve(), False, profile, kind, "Many", "Owner")
            assert ref.keys() == got.keys()
            for key in ref:
                assert ref[key] == got[key], (key, ref[key], got[key])
                print(key, "match")
    for row in removal.sources("grpc"):
        # A repeated field with no elements has no wire bytes, whether omitted or explicitly empty.
        kind = "Collection" if row["Source"] == "collection" else "NoStages"
        ref = run(args.reference.resolve(), True, row["Profile"], kind, "Many", "Owner")
        got = run(args.native.resolve(), False, row["Profile"], kind, "Many", "Owner")
        assert ref == got, (row, ref, got)
        print(row, "match")
    for row in removal.cases():
        ref = run(args.reference.resolve(), True, row["Profile"], "Remove", "Many", "Owner", row=row)
        got = run(args.native.resolve(), False, row["Profile"], "Remove", "Many", "Owner", row=row)
        assert ref[0][0] == "0" and ref == got, (row, ref, got)
        print(row, "match")
    raise SystemExit(0)
if args.sort_name_only:
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/enterprise-pipeline-sort-name.tsv"
    with table.open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            ref = run(args.reference.resolve(), True, row["Profile"], "SortName", "Many", "Owner", row=row)
            got = run(args.native.resolve(), False, row["Profile"], "SortName", "Many", "Owner", row=row)
            assert ref[0][0] == "0" and ref == got, (row, ref, got)
            print(row, "match")
    raise SystemExit(0)
for profile in ("emulator", "strict"):
    for amount in (-1, 0, 1, 2, 3, (1 << 63) - 1, -(1 << 63)):
        kind = f"Offset{amount}"
        ref = run(args.reference.resolve(), True, profile, kind, "Many", "Owner")
        got = run(args.native.resolve(), False, profile, kind, "Many", "Owner")
        assert ref == got, (profile, kind, ref[0], got[0], len(ref[1]), len(got[1]))
        print(profile, kind, "match")
if args.offset_only:
    raise SystemExit(0)
table = pathlib.Path(__file__).resolve().parents[2] / 'verification/pict/enterprise-pipeline-grpc.tsv'
with table.open(newline='') as handle:
    rows = list(csv.DictReader(handle, delimiter='\t'))
for row in rows:
    profile, kind, collection, caller = row['Profile'].lower(), row['Stage'], row['Collection'], row['Caller']
    ref = run(args.reference.resolve(), True, profile, kind, collection, caller)
    got = run(args.native.resolve(), False, profile, kind, collection, caller)
    assert ref == got, (profile, kind, collection, caller, ref[0], got[0], ref[1].hex(), got[1].hex())
    print(profile, kind, collection, caller, 'match')

for profile in ('emulator', 'strict'):
    ref = run(args.reference.resolve(), True, profile, 'CollectionLarge', 'Many', 'Owner')
    got = run(args.native.resolve(), False, profile, 'CollectionLarge', 'Many', 'Owner')
    assert ref == got, (profile, ref[0], got[0], len(ref[1]), len(got[1]))
    position = frames = 0
    while position < len(got[1]):
        assert len(got[1]) - position >= 5 and got[1][position] == 0
        length = int.from_bytes(got[1][position + 1:position + 5], 'big')
        position += 5 + length
        frames += 1
    assert position == len(got[1]) and frames == 2
    print(profile, 'CollectionLarge', 'two frames match')

for profile in ('emulator', 'strict'):
    for kind in ('WidthRecorded', 'WidthReserved', 'WidthPlainOther', 'Width66'):
        ref = run(args.reference.resolve(), True, profile, kind, 'Empty', 'Owner')
        got = run(args.native.resolve(), False, profile, kind, 'Empty', 'Owner')
        assert ref == got, (profile, kind, ref, got)
        print(profile, kind, 'match')

ref = run(args.reference.resolve(), True, 'emulator', 'Collection', 'One', 'Owner', '1970-01-01T00:00:00Z')
got = run(args.native.resolve(), False, 'emulator', 'Collection', 'One', 'Owner', '1970-01-01T00:00:00Z')
assert ref == got, ('epoch', ref[0], got[0], ref[1].hex(), got[1].hex())
print('emulator epoch Collection One match')

for profile in ('emulator', 'strict'):
    ref = run(args.reference.resolve(), True, profile, 'EmptyThenLimit', 'Empty', 'Owner')
    got = run(args.native.resolve(), False, profile, 'EmptyThenLimit', 'Empty', 'Owner')
    assert ref == got, (profile, 'EmptyThenLimit', ref, got)
    print(profile, 'EmptyThenLimit match')

def normalized_select(raw):
    result = []
    offset = 0
    while offset < len(raw):
        length = int.from_bytes(raw[offset + 1:offset + 5], 'big')
        frame = raw[offset + 5:offset + 5 + length]
        results = []
        for number, value in fields(frame):
            if number == 2:
                pairs = []
                for doc_number, entry in fields(value):
                    assert doc_number == 2
                    parts = dict(fields(entry))
                    pairs.append((parts[1], parts[2]))
                results.append(tuple(sorted(pairs)))
        result.append(tuple(results))
        offset += 5 + length
    return tuple(result)

for profile in ('emulator', 'strict'):
    ref = run(args.reference.resolve(), True, profile, 'SelectTwo', 'Many', 'Owner')
    got = run(args.native.resolve(), False, profile, 'SelectTwo', 'Many', 'Owner')
    assert ref[0] == got[0] and normalized_select(ref[1]) == normalized_select(got[1]), (profile, ref[0], got[0])
    print(profile, 'SelectTwo semantic match')

depth_table = pathlib.Path(__file__).resolve().parents[2] / 'verification/pict/enterprise-pipeline-depth.tsv'
with depth_table.open(newline='') as handle:
    depth_rows = list(csv.DictReader(handle, delimiter='\t'))
for row in depth_rows:
    profile = row['Profile'].lower()
    kind = row['Operation'] + 'Depth' + row['Depth']
    ref = run(args.reference.resolve(), True, profile, kind, 'One', 'Owner')
    got = run(args.native.resolve(), False, profile, kind, 'One', 'Owner')
    assert ref == got, (profile, kind, ref[0], got[0], len(ref[1]), len(got[1]))
    print(profile, kind, 'match')

for profile in ('emulator', 'strict'):
    ref = run(args.reference.resolve(), True, profile, 'SelectQuoted', 'Many', 'Owner')
    got = run(args.native.resolve(), False, profile, 'SelectQuoted', 'Many', 'Owner')
    assert ref == got, (profile, 'SelectQuoted', ref[0], got[0])
    print(profile, 'SelectQuoted match')

for profile in ('emulator', 'strict'):
    for kind in ('LimitHuge', 'LimitMax'):
        ref = run(args.reference.resolve(), True, profile, kind, 'Many', 'Owner')
        got = run(args.native.resolve(), False, profile, kind, 'Many', 'Owner')
        assert ref == got, (profile, kind, ref[0], got[0])
        print(profile, kind, 'match')

for profile in ('emulator', 'strict'):
    for kind in ('LimitNegative', 'LimitMin'):
        ref = run(args.reference.resolve(), True, profile, kind, 'Many', 'Owner')
        got = run(args.native.resolve(), False, profile, kind, 'Many', 'Owner')
        assert ref == got, (profile, kind, ref[0], got[0])
        print(profile, kind, 'match')

subprocess.run(['node', str(pathlib.Path(__file__).with_name('firestore_enterprise_stream.mjs')),
                str(args.native.resolve()), str(args.reference.resolve())], check=True)
