"""Compare Firestore REST malformed JSON syntax diagnostics byte-for-byte across all routes."""
import argparse
import csv
import http.client
import json
import random
import time
from pathlib import Path

from firestore_create_collection_id import DOCS, PROJECT, server

ADMIN_BASE = f"/v1/projects/{PROJECT}/databases"
BASELINE = Path(__file__).resolve().with_name("firestore_rest_json_syntax_known_differences.json")

ROUTES = {
    "CreateDocument": ("POST", DOCS + "/c?documentId=syn1"),
    "PatchDocument": ("PATCH", DOCS + "/c/d"),
    "Commit": ("POST", DOCS + ":commit"),
    "BatchWrite": ("POST", DOCS + ":batchWrite"),
    "BatchGet": ("POST", DOCS + ":batchGet"),
    "BeginTransaction": ("POST", DOCS + ":beginTransaction"),
    "Rollback": ("POST", DOCS + ":rollback"),
    "RunQuery": ("POST", DOCS + ":runQuery"),
    "RunAggregationQuery": ("POST", DOCS + ":runAggregationQuery"),
    "ListCollectionIds": ("POST", DOCS + ":listCollectionIds"),
    "PartitionQuery": ("POST", DOCS + ":partitionQuery"),
    "ExecutePipeline": ("POST", DOCS + ":executePipeline"),
    "AdminCreateDb": ("POST", ADMIN_BASE + "?databaseId=syndb1"),
    "AdminExport": ("POST", ADMIN_BASE + "/(default):exportDocuments"),
}

# Routes safe for arbitrary generated payloads (including payloads that accidentally parse as valid JSON):
# every one produces a deterministic answer without random IDs or random transaction tokens.
FUZZ_ROUTES = [
    ("PATCH", DOCS + "/c/d"),
    ("POST", DOCS + "/c?documentId=synf"),
    ("POST", DOCS + ":commit"),
    ("POST", DOCS + ":batchWrite"),
    ("POST", DOCS + ":batchGet"),
    ("POST", DOCS + ":rollback"),
    ("POST", DOCS + ":runQuery"),
    ("POST", DOCS + ":runAggregationQuery"),
    ("POST", DOCS + ":listCollectionIds"),
    ("POST", DOCS + ":partitionQuery"),
    ("POST", DOCS + ":executePipeline"),
    ("POST", DOCS + "/c/d:runQuery"),
    ("POST", DOCS + "/c/d:runAggregationQuery"),
    ("POST", DOCS + "/c/d:listCollectionIds"),
    ("POST", DOCS + "/c/d:partitionQuery"),
    ("POST", ADMIN_BASE + "/(default):exportDocuments"),
]

SYNTAX_CASES = {
    "WhitespaceOnly": b" \t\r\n\x0b\x0c",
    "BareWord": b"not json",
    "TruncatedValue": b'{"fields":',
    "TruncatedKey": b"{",
    "TruncatedColon": b"{x",
    "MissingColon": b"{not json",
    "MissingCommaObj": b'{"a": 1 2}',
    "MissingCommaArr": b"[1 2]",
    "UnexpectedInArr": b'{"writes":[}',
    "ArrayOpenEof": b"[",
    "ReservedKey": b"{true: 1}",
    "TrailingGarbage": b"{} trailing",
    "ClosingQuote": b'{"a":"unterminated',
    "IllegalHex": b'["\\u12"]',
    "InvalidEscape": b'["\\uzzzz"]',
    "MissingLowSurr": b'["\\ud800x"]',
    "InvalidLowSurr": b'["\\ud800\\u0041"]',
    "LoneLowSurr": b'["\\udc00"]',
    "NonUtf8InString": b'["\xff"]',
    "OctalNumber": b"[01]",
    "HexNumber": b"[0x1]",
    "BadNumber": b"[1-2]",
    "HugeDouble": b"[1e999]",
    "DepthOver100": b"[" * 101 + b"]" * 101,
    "DepthOver128": b"[" * 130 + b"]" * 130,
    "ContextWindow20": b'{"k": ' + b"1" * 40 + b", x}",
    "LossyUtf8Context": b"{a b\xf0\x90\x80=\xed\xa0\x80\x00",
    "LenientTrailingComma": b'{"a": [1,],}',
    "LenientBareKey": b"{a: 'x'}",
}

LENIENT_ROUTE_BODIES = {
    ("BatchWrite", "LenientTrailingComma"): b'{"writes": [],}',
    ("BatchWrite", "LenientBareKey"): b"{writes: []}",
    ("ListCollectionIds", "LenientTrailingComma"): b'{"pageSize": 1,}',
    ("ListCollectionIds", "LenientBareKey"): b"{pageSize: 1}",
    ("PartitionQuery", "LenientTrailingComma"): b'{"partitionCount": "1",}',
    ("PartitionQuery", "LenientBareKey"): b"{partitionCount: '1'}",
    ("BatchGet", "LenientTrailingComma"): b'{"documents": [],}',
    ("BatchGet", "LenientBareKey"): b"{documents: []}",
}


class Client:
    def __init__(self, host):
        self.host = host
        self.conn = None

    def request(self, method, path, body):
        for attempt in range(2):
            if self.conn is None:
                self.conn = http.client.HTTPConnection(self.host, timeout=10)
            try:
                self.conn.request(
                    method,
                    path,
                    body,
                    {
                        "Content-Type": "application/json",
                        "Authorization": "Bearer owner",
                        "Connection": "keep-alive",
                    },
                )
                resp = self.conn.getresponse()
                data = resp.read()
                return resp.status, data
            except (http.client.HTTPException, OSError):
                self.close()
                if attempt == 1:
                    raise

    def close(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except OSError:
                pass
            self.conn = None


def build_chain(n):
    head = (
        b'{"structuredPipeline":{"pipeline":{"stages":[{"name":"collection","args":[{"referenceValue":"/ne"}]},'
        b'{"name":"select","args":[{"mapValue":{"fields":{"v":'
    )
    open_fn = b'{"functionValue":{"name":"array","args":['
    leaf = b'{"fieldReferenceValue":"i"}'
    close_fn = b"]}}"
    tail = b"}}}]}}}"
    return head + open_fn * n + leaf + close_fn * n + tail


def edge_cases():
    """Targeted cases exercising every branch of json_syntax.rs and serve.rs::request_body."""
    cases = []

    def add(label, method, path, body):
        cases.append((label, method, path, body))

    # Every error branch of json_syntax.rs on both non-streaming (:commit) and streaming (:runQuery).
    syntax_bodies = [
        ("ws-all", b" \t\n\x0b\x0c\r"),
        ("bare-word", b"not json"),
        ("short-tail-1", b"}"),
        ("short-tail-4", b"abcd"),
        ("short-tail-5", b"abcde"),
        ("short-tail-comma", b"[,]"),
        ("unknown-char-val", b'{"a": #1}'),
        ("unknown-char-root", b"@"),
        ("unknown-char-obj", b"{@}"),
        ("unknown-char-colon", b"{a @}"),
        ("unknown-char-after-pair", b'{"a":1@}'),
        ("unknown-char-arr", b"[@]"),
        ("unknown-char-after-elem", b"[1@]"),
        ("eof-obj", b"{"),
        ("eof-colon-quoted", b'{"a"'),
        ("eof-colon-bare", b"{x"),
        ("eof-val", b'{"a":'),
        ("eof-after-pair", b'{"a":1'),
        ("eof-arr", b"["),
        ("eof-after-elem", b"[1"),
        ("eof-string", b'"abc'),
        ("eof-string-backslash", b'"abc\\'),
        ("eof-single-quote", b"'abc"),
        ("eof-single-quote-bs", b"'abc\\"),
        ("obj-comma-first", b"{,}"),
        ("obj-reserved-true", b"{true: 1}"),
        ("obj-reserved-false", b"{false: 1}"),
        ("obj-reserved-null", b"{null: 1}"),
        ("obj-bare-trueish-bad", b"{trueish 1}"),
        ("obj-bare-falsehood-bad", b"{falsehood 1}"),
        ("obj-bare-nullValue-bad", b"{nullValue 1}"),
        ("obj-number-key", b"{1: 2}"),
        ("obj-missing-colon", b'{"a" 1}'),
        ("obj-missing-comma", b'{"a": 1 2}'),
        ("arr-missing-comma", b"[1 2]"),
        ("trailing-garbage", b"{} x"),
        ("trailing-ws-garbage", b"{} \x0b\x0c x"),
        ("num-octal", b"[01]"),
        ("num-neg-octal", b"[-01]"),
        ("num-zero-zero", b"[00]"),
        ("num-neg-zero-zero", b"[-00]"),
        ("num-hex", b"[0x1]"),
        ("num-neg-hex", b"[-0x1]"),
        ("num-zero-minus", b"[0-1]"),
        ("num-hex-float-e", b"[0x1e2]"),
        ("num-hex-float-dot", b"[0x1.2]"),
        ("num-bad-minus", b"[-]"),
        ("num-bad-double-minus", b"[--1]"),
        ("num-bad-sub", b"[1-2]"),
        ("num-bad-add", b"[1+2]"),
        ("num-bad-dotdot", b"[1..2]"),
        ("num-bad-exp-empty", b"[1e]"),
        ("num-bad-exp-plus", b"[1e+]"),
        ("num-bad-exp-minus", b"[1e-]"),
        ("num-bad-exp-twice", b"[1e2e3]"),
        ("num-bad-neg-dot", b"[-.]"),
        ("num-bad-x", b"[1x]"),
        ("num-huge-exp", b"[1e999]"),
        ("num-neg-huge-exp", b"[-1e999]"),
        ("num-huge-int", b"[" + b"1" + b"0" * 400 + b"]"),
        ("num-neg-huge-int", b"[-" + b"1" + b"0" * 400 + b"]"),
        ("num-valid-weird-floats-trail", b"[1., -.5, 01.5, 01e2, -0, 1e-999, 0e999999, 18446744073709551615, 18446744073709551616, -9223372036854775808, -9223372036854775809] x"),
        ("esc-illegal-hex-0", b'["\\u"]'),
        ("esc-illegal-hex-2", b'["\\u12"]'),
        ("esc-illegal-hex-3", b'["\\u123"]'),
        ("esc-invalid-hex", b'["\\uzzzz"]'),
        ("esc-missing-low-eof", b'["\\ud800"]'),
        ("esc-missing-low-short", b'["\\ud800\\u12"]'),
        ("esc-missing-low-char", b'["\\ud800x"]'),
        ("esc-missing-low-long", b'["\\ud800xxxxxxx"]'),
        ("esc-invalid-low-hex", b'["\\ud800\\uzzzz"]'),
        ("esc-invalid-low-range", b'["\\ud800\\u0041"]'),
        ("esc-lone-low", b'["\\udc00"]'),
        ("esc-lone-low-max", b'["\\udfff"]'),
        ("esc-valid-surrogate-trail", b'["\\ud83d\\ude00"] x'),
        ("esc-lenient-vq-trail", b'["\\v\\q\\a\\1\\x"] x'),
        ("str-non-utf8", b'["\xff"]'),
        ("str-non-utf8-unterminated", b'["\xff'),
        ("str-non-utf8-bad-esc", b'["\xff\\uzzzz"]'),
        ("str-raw-ctl-trail", b'["a\x00\x01\x1fb"] x'),
        ("window-20-exact", b'{"k": ' + b"1" * 40 + b", x}"),
        ("window-lossy-1", b"{a \x80\xc0\x80\xc2\xe0\x9f\x80\xe0\xa0\xed\xa0\x80\xf0\x8f\x80\x80\xf0\x90\x80\xf4\x90\x80\x80\xf5\xff"),
        ("window-nul", b"{a b\x00c"),
        ("window-clip-utf8", b"{a b" + b"x" * 18 + "é".encode()),
        ("depth-99-trail", b"[" * 99 + b"]" * 99 + b" x"),
        ("depth-100-trail", b"[" * 100 + b"]" * 100 + b" x"),
        ("depth-101-trail", b"[" * 101 + b"]" * 101 + b" x"),
        ("depth-128", b"[" * 128 + b"]" * 128),
        ("depth-129", b"[" * 129 + b"]" * 129),
        ("depth-101-key-trail", b'{"myKey":' + b"[" * 100 + b"]" * 100 + b"} x"),
        ("depth-long-key-ascii-1024", b"[" * 99 + b'{"' + b"k" * 1024 + b'":[1]}' + b"]" * 99 + b" x"),
        ("depth-long-key-ascii-1025", b"[" * 99 + b'{"' + b"k" * 1025 + b'":[1]}' + b"]" * 99 + b" x"),
        ("depth-long-key-utf8-1025", b"[" * 99 + b'{"' + b"a" + "é".encode() * 512 + b'":[1]}' + b"]" * 99 + b" x"),
        ("depth-long-key-utf8-4b", b"[" * 99 + b'{"' + "😀".encode() * 300 + b'":[1]}' + b"]" * 99 + b" x"),
    ]
    for name, body in syntax_bodies:
        add(f"commit/{name}", "POST", DOCS + ":commit", body)
        add(f"runQuery/{name}", "POST", DOCS + ":runQuery", body)

    # Depth 101..127 boundary: refused under strict (depth > 100), accepted via serde_json fallback under emulator
    # (up to 127 containers), then refused under both at depth 128. Tested on :runQuery where array-root post-parse matches.
    for d in (100, 101, 126, 127, 128, 129):
        add(f"runQuery/depth-bare-{d}", "POST", DOCS + ":runQuery", b"[" * d + b"]" * d)
    add("runQuery/depth-bare-101-key", "POST", DOCS + ":runQuery", b'{"myKey":' + b"[" * 100 + b"]" * 100 + b"}")

    # :batchGet must NOT wrap syntax errors in [], and accepts lenient valid JSON cleanly.
    add("batchGet/syntax-err", "POST", DOCS + ":batchGet", b'{"documents":[1,}')
    add("batchGet/lenient-valid", "POST", DOCS + ":batchGet", b"{documents: [],}")

    # :executePipeline special strict/emulator cases (recorded raw bodies, lenient-only, official grammar).
    for name, body in [
        ("recorded-not-json", b"not json"),
        ("recorded-truncated", b'{"structuredPipeline":{"pipeline":{"stag'),
        ("recorded-chain-32", build_chain(32)),
        ("unrecorded-open", b"{"),
        ("unrecorded-not-json-space", b"not json "),
        ("lenient-trailing-obj", b'{"a": 1,}'),
        ("lenient-trailing-arr", b'{"a": [1,]}'),
        ("lenient-bare-key", b"{a: 1}"),
        ("lenient-single-quote", b"{'a': 'x'}"),
        ("lenient-esc-q", b'{"a": "\\q"}'),
        ("lenient-esc-v", b'{"a": "\\v"}'),
        ("official-trailing-ignored", b'{"a": 1} trailing'),
        ("official-depth-key", b'{"other":' + b"[" * 100 + b"0" + b"]" * 100 + b"}"),
    ]:
        add(f"executePipeline/{name}", "POST", DOCS + ":executePipeline", body)

    # GET and DELETE with broken JSON body, plus parented custom methods and Admin routes.
    add("get-doc/broken", "GET", DOCS + "/c/d", b"{broken")
    add("delete-doc/broken", "DELETE", DOCS + "/c/d", b"{broken")
    add("parent-runQuery/broken", "POST", DOCS + "/c/d:runQuery", b"{x")
    add("parent-runAgg/broken", "POST", DOCS + "/c/d:runAggregationQuery", b"[")
    add("parent-listCol/broken", "POST", DOCS + "/c/d:listCollectionIds", b"{")
    add("parent-partQuery/broken", "POST", DOCS + "/c/d:partitionQuery", b"{")
    add("admin-patch-db/broken", "PATCH", ADMIN_BASE + "/(default)", b'{"type":')
    add("admin-import/broken", "POST", ADMIN_BASE + "/(default):importDocuments", b"{x")
    add("admin-bulk-delete/broken", "POST", ADMIN_BASE + "/(default):bulkDeleteDocuments", b"not json")
    add("admin-fields-patch/broken", "PATCH", ADMIN_BASE + "/(default)/collectionGroups/c/fields/f", b"[1 2]")
    add("admin-indexes-create/broken", "POST", ADMIN_BASE + "/(default)/collectionGroups/c/indexes", b'["\\u12"]')

    return cases


def generate_random_cases(count, seed):
    rng = random.Random(seed)
    ws_chars = [b" ", b"\t", b"\n", b"\x0b", b"\x0c", b"\r"]
    bad_utf8_chunks = [
        b"\x80",
        b"\xc0\x80",
        b"\xc2",
        b"\xe0\x9f\x80",
        b"\xe0\xa0",
        b"\xed\xa0\x80",
        b"\xf0\x8f\x80\x80",
        b"\xf0\x90\x80",
        b"\xf4\x90\x80\x80",
        b"\xf5",
        b"\xff",
        b"\x00",
        "é".encode(),
        "あ".encode(),
        "😀".encode(),
    ]
    tokens = [
        b"{", b"}", b"[", b"]", b":", b",", b'"a"', b"'b'", b"key", b"true", b"false", b"null",
        b"trueish", b"nullValue", b"0", b"1", b"-1", b"01", b"-01", b"0x1", b"0x1e2", b"1-2",
        b"1e999", b"1.", b"-.5", b"-", b"#", b"@", b"\\u12", b'"\\uzzzz"', b'"\\ud800x"',
        b'"\\ud800\\u0041"', b'"\\udc00"', b'"\\v"', b'"\\q"', b'"unterm', b"'unterm",
        b'["\xff"]', b"   ", b"\x0b\x0c",
    ]
    num_alphabet = b"0123456789+-x.eE"

    cases = []
    for i in range(count):
        method, path = FUZZ_ROUTES[rng.randrange(len(FUZZ_ROUTES))]
        kind = rng.randrange(7)
        if kind == 0:
            # Random token soup (guarantees high density of parser state transitions).
            n = rng.randint(1, 10)
            parts = []
            for _ in range(n):
                if rng.random() < 0.35:
                    parts.append(rng.choice(ws_chars) * rng.randint(1, 3))
                parts.append(rng.choice(tokens))
            body = b"".join(parts)
        elif kind == 1:
            # Weird number token inside array or object, followed by a syntax breaker if valid.
            first = rng.choice(b"-0123456789")
            rest = bytes(rng.choice(num_alphabet) for _ in range(rng.randint(0, 12)))
            num = bytes([first]) + rest
            wrap = rng.randrange(4)
            if wrap == 0:
                body = b"[" + num + b"] x"
            elif wrap == 1:
                body = b'{"n":' + num + b"} x"
            elif wrap == 2:
                body = num + b" x"
            else:
                body = b"[" + num
        elif kind == 2:
            # String / escape / surrogate / non-UTF-8 fuzzing (always syntax-broken at or after the string).
            q = rng.choice([b'"', b"'"])
            pieces = [q]
            for _ in range(rng.randint(1, 6)):
                sub = rng.randrange(5)
                if sub == 0:
                    pieces.append(rng.choice(bad_utf8_chunks))
                elif sub == 1:
                    pieces.append(b"\\" + rng.choice([b"u", b"n", b"v", b"q", b'"', b"'", b"\\", b"/", b"b", b"f", b"r", b"t", b"0"]))
                elif sub == 2:
                    hex_chars = b"0123456789abcdefABCDEFxz"
                    pieces.append(b"\\u" + bytes(rng.choice(hex_chars) for _ in range(rng.randint(0, 5))))
                elif sub == 3:
                    hi = rng.choice([b"d800", b"dbff", b"dc00", b"dfff", b"0041"])
                    pieces.append(b"\\u" + hi)
                else:
                    pieces.append(b"a" * rng.randint(1, 25))
            if rng.random() < 0.7:
                pieces.append(q)
                tail = rng.choice([b" x", b" 1]", b",@}"])
            else:
                tail = b""
            body = rng.choice([b"", b"[", b'{"k":']) + b"".join(pieces) + tail
        elif kind == 3:
            # Context window boundary (around 20 bytes before and after) with UTF-8/NUL/invalid bytes.
            left = b"".join(rng.choice(bad_utf8_chunks + [b"a", b"1"]) for _ in range(rng.randint(0, 30)))
            right = b"".join(rng.choice(bad_utf8_chunks + [b"z", b"2"]) for _ in range(rng.randint(0, 30)))
            prefix = rng.choice([b'{"k":"', b"{k "])
            if prefix == b'{"k":"':
                body = b'{"k":"' + b"a" * rng.randint(0, 30) + b'" ' + right
            else:
                body = b"{" + b"k" * rng.randint(1, 30) + b" " + left + b" " + right
        elif kind == 4:
            # Nesting depth around 100 and 128, mixed {} and [] (broken with trailing/unclosed or >127).
            depth = rng.choice([1, 2, 50, 99, 100, 101, 102, 126, 127, 128, 129, 132])
            if depth >= 128 and rng.random() < 0.5:
                body = b"[" * depth + rng.choice([b"", b"1"]) + b"]" * depth
            elif rng.random() < 0.5:
                body = b"[" * depth + rng.choice([b"", b"1", b"{"]) + (b"]" * depth + b" x" if rng.random() < 0.6 else b"")
            else:
                key = rng.choice([b"k", b"x" * 10, b""])
                if key:
                    body = b'{"' + key + b'":' + b"[" * depth + b"]" * depth + b"} x"
                else:
                    body = b'{"":' * depth + b"1" + b"}" * depth + b" x"
        elif kind == 5:
            # Broken objects / reserved keys / missing colons / trailing garbage / duplicate keys.
            k1 = rng.choice([b"a", b"true", b"false", b"null", b"trueish", b"nullValue", b"$k_1", b'"a"', b"'a'"])
            k2 = rng.choice([b"b", b'"b"', b"'b'", b"a", b""])
            sep = rng.choice([b":", b" ", b""])
            trail = rng.choice([b",", b"", b" trailing"])
            close = rng.choice([b"} x", b""])
            body = b"{" + k1 + sep + rng.choice([b"1", b"'v'", b"[1,]", b""]) + b"," + k2 + b":2" + trail + close
        else:
            # Prefix truncation of a realistic Firestore body.
            sample = rng.choice([
                b'{"structuredQuery":{"from":[{"collectionId":"items"}],"limit":1}}',
                b'{"writes":[{"update":{"name":"projects/p/databases/(default)/documents/c/d","fields":{"a":{"stringValue":"x"}}}}]}',
                b'{"documents":["projects/p/databases/(default)/documents/c/d"]}',
                b'{"structuredAggregationQuery":{"aggregations":[{"count":{},"alias":"n"}]}}',
            ])
            cut = rng.randint(1, len(sample) - 1)
            body = sample[:cut] + rng.choice([b"", b"}", b"]", b",", b" x"])
        if kind == 0:
            # Append a guaranteed trailing token so random token soup never accidentally forms a valid root value.
            body = body + b" @"
        cases.append((f"gen#{i}", method, path, body))
    return cases


def load_baseline():
    data = json.loads(BASELINE.read_text())
    pinned = {}
    for entry in data.get("cases", []):
        key = (entry["profile"], entry["label"])
        assert entry["why"] in data.get("why", {}), entry
        pinned[key] = entry
    return pinned


def run_all(native, reference, count, seed):
    started = time.monotonic()
    pict_path = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-json-syntax-matrix.tsv"
    with pict_path.open() as f:
        pict_rows = list(csv.DictReader(f, delimiter="\t"))

    edges = edge_cases()
    generated = generate_random_cases(count, seed)
    pinned = load_baseline()

    total_checks = 0
    unexpected_diffs = []
    matched_pinned = set()

    for profile in ("emulator", "strict"):
        plan = []
        for idx, row in enumerate(pict_rows):
            if row["Profile"] != profile:
                continue
            method, path = ROUTES[row["Route"]]
            body = LENIENT_ROUTE_BODIES.get((row["Route"], row["SyntaxCase"]), SYNTAX_CASES[row["SyntaxCase"]])
            plan.append((f"pict/{row['Route']}/{row['SyntaxCase']}#{idx}", method, path, body))
        for label, method, path, body in edges:
            plan.append((f"edge/{label}", method, path, body))
        # Split generated cases across both profiles so --count N runs N generated cases in total.
        half = count // 2
        gen_slice = generated[:half] if profile == "emulator" else generated[half:]
        for label, method, path, body in gen_slice:
            plan.append((label, method, path, body))

        with server(reference, profile, True) as ref_host, server(native, profile, False) as nat_host:
            ref_client = Client(ref_host)
            nat_client = Client(nat_host)
            try:
                for label, method, path, body in plan:
                    total_checks += 1
                    want_status, want_body = ref_client.request(method, path, body)
                    have_status, have_body = nat_client.request(method, path, body)
                    key = (profile, label)
                    if (want_status, want_body) != (have_status, have_body):
                        if key in pinned:
                            matched_pinned.add(key)
                        else:
                            unexpected_diffs.append({
                                "profile": profile,
                                "label": label,
                                "method": method,
                                "path": path,
                                "body_hex": body[:160].hex(),
                                "body_repr": repr(body[:160]),
                                "ref_status": want_status,
                                "ref_body": want_body[:400].decode("utf-8", "replace"),
                                "c_status": have_status,
                                "c_body": have_body[:400].decode("utf-8", "replace"),
                            })
                            if len(unexpected_diffs) >= 25:
                                break
            finally:
                ref_client.close()
                nat_client.close()
        if unexpected_diffs:
            break

    stale_pinned = sorted(set(pinned.keys()) - matched_pinned)
    elapsed = time.monotonic() - started

    if unexpected_diffs:
        for diff in unexpected_diffs[:10]:
            print("DIFF:", json.dumps(diff, ensure_ascii=False))
        raise AssertionError(
            f"{len(unexpected_diffs)} unexpected differences in {total_checks} checks ({elapsed:.2f}s)"
        )
    if stale_pinned:
        raise AssertionError(f"stale pinned differences no longer reproduce: {stale_pinned}")

    print(
        f"firestore_rest_json_syntax: {total_checks} checks matched byte-for-byte "
        f"(pict={len(pict_rows)}, edge={len(edges) * 2}, generated={count}, seed={seed}, "
        f"pinned={len(matched_pinned)}, diffs=0, {elapsed:.2f}s)"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--count", type=int, default=2000, help="Total seeded random cases across both profiles")
    parser.add_argument("--seed", type=int, default=1, help="Fixed RNG seed")
    args = parser.parse_args()
    run_all(args.native.resolve(), args.reference.resolve(), args.count, args.seed)


if __name__ == "__main__":
    main()
