"""Compare standalone Google JSON rendering with fireemu v0.80.2."""
import csv
import ctypes as c
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys


class Slice(c.Structure):
    _fields_ = [("ptr", c.c_char_p), ("len", c.c_size_t)]

    def __init__(self, text):
        raw = text.encode()
        super().__init__(raw, len(raw))


class Buffer(c.Structure):
    _fields_ = [("data", c.c_void_p), ("capacity", c.c_size_t), ("len", c.c_size_t)]


lib = c.CDLL(sys.argv[1])


def bind(name, *types):
    fn = getattr(lib, "femu_google_" + name)
    fn.argtypes = [c.POINTER(Buffer), *types]
    fn.restype = c.c_bool
    return fn


field = bind("field", Slice)
map_key = bind("map_key", Slice)
index = bind("index", c.c_size_t, c.c_bool)
quote = bind("quote", c.c_int, Slice)
message = bind("message", c.c_int, Slice, Slice, Slice)
describe = bind("describe", c.c_int, Slice, Slice, c.c_int, Slice)
echo = bind("echo", Slice)
UNKNOWN, ROOT, INVALID, ONEOF, QUERY = range(5)
JSON, BOUNDED, RAW = range(3)


def render(*steps):
    data = c.create_string_buffer(16384)
    out = Buffer(c.addressof(data), len(data), 0)
    for fn, *args in steps:
        if not fn(c.byref(out), *args):
            raise ValueError(fn.__name__)
    return data.raw[:out.len].decode()


# bind_list_parameters is private. Read the format string from the reference.
repo = Path(os.environ.get("FEMU_REFERENCE_REPO") or "../firebase-emulator")
source = (repo / "crates/fireemu-adapter-grpc/src/rest/mod.rs").read_text()
template, = re.findall(r'("Invalid JSON payload received\. Unknown name .*Cannot bind query parameter.*?")\s*,', source)
for name in ("", "x", 'a"b', "x" * 1024, "x" * 1023 + "€"):
    got = render((message, QUERY, Slice(""), Slice(""), Slice(name)))
    bounded = name if len(name.encode()) <= 1024 else name.encode()[:1024].decode(errors="ignore") + "..."
    if got != json.loads(template).format(bounded):
        raise ValueError("ListDocuments query refusal mismatch")
print("ListDocuments: 5 refusal messages, 0 differences")


def path(*segments):
    """Strings name fields, integers select repeated items, and (i,) selects map value i."""
    steps = []
    for segment in segments:
        if isinstance(segment, str):
            steps.append((field, Slice(segment)))
        elif isinstance(segment, int):
            steps.append((index, segment, False))
        else:
            steps.append((index, segment[0], True))
    return render(*steps)


def refusal(form, at, kind, detail):
    return at, render((message, form, Slice(at), Slice(kind), Slice(detail)))


def unknown(at, key, mode=BOUNDED):
    result = refusal(UNKNOWN, at, "", render((quote, mode, Slice(key))))
    assert result[1] == render((describe, UNKNOWN, Slice(at), Slice(""), mode, Slice(key)))
    return result


def response(rows):
    # Response policy stays outside the renderer. production_status.rs:398-418,448-459.
    text = "\n".join(desc for _, desc in rows)
    violations = [dict(description=desc, **({"field": at} if at else {})) for at, desc in rows]
    detail = {"@type": "type.googleapis.com/google.rpc.BadRequest", "fieldViolations": violations}
    return {"grpc": 3, "message": text, "http": 400, "body": {"error": {
        "code": 400, "status": "INVALID_ARGUMENT", "message": text, "details": [detail]}}}


cases = []


def add(method, body, expected):
    cases.append(({"method": method, "body": body}, expected))


keys = dict(ascii="extra", quote='a"b', newline="a\nb", unicode="日本語",
            exact="a"*1024, over="a"*1025, split="x"*1023+"日", control="\0\b\t\r\f\\\x1f", empty="")
parts = {"field": ("config", "policy"), "index": ("events", 12), "entry": ("attributes", (3,))}
paths = {"field": "config.policy", "index": "events[12]", "entry": "attributes[3].value"}
with open("verification/pict/google-json-paths.tsv", encoding="utf8") as table:
    rows = list(csv.DictReader(table, delimiter="\t"))
for row in rows:
    key, part, mode = keys[row["Key"]], row["Part"], row["Quote"]
    if part == "key":
        at = render((field, Slice("config.labels")), (map_key, Slice(key)))
        paths[part] = f"config.labels[{key}]"
    else:
        at = path(*parts[part])
    # config_proto.rs:575, eventarc_strict.rs:1502, remote_config.rs:55.
    quoted = json.dumps(key, ensure_ascii=False)
    if mode != "json":
        raw = key.encode()
        if mode == "bounded" and len(raw) > 1024:
            key_text = raw[:1024].decode(errors="ignore") + "..."
        else:
            key_text = key
        quoted = '"' + key_text + '"'
    expected = f"Invalid JSON payload received. Unknown name {quoted} at '{paths[part]}': Cannot find field."
    if unknown(at, key, {"json": JSON, "bounded": BOUNDED, "raw": RAW}[mode]) != (paths[part], expected):
        raise AssertionError(row)

rng = random.Random(794)
for key in list(keys.values()) + ["x" + "".join(rng.choices('a"\\\n\0日😀', k=rng.randrange(60))) for _ in range(100)]:
    body = {key: 1}
    add("value", body, unknown(path("writes", 0), key, JSON)[1])
    doc = {"fields": {"a": {"stringValue": "ok"}, "z": body}}
    desc = unknown(path("writes", 0, "update", "fields", (1,)), key, JSON)[1]
    add("document", doc, desc)
    add("write", {"update": doc}, desc)
    add("documentKeys", body, response([unknown(path("document"), key)]))
    add("runQuery", {"structuredQuery": {"from": [body]}},
        response([unknown(path("structured_query", "from", 0), key)]))

for method in ("runQuery", "runAggregationQuery", "partitionQuery", "listCollectionIds", "executePipeline"):
    add(method, {"extra": 0}, response([unknown("", "extra")]))
    add(method, [], response([refusal(ROOT, "", "", '""')]))
    add(method, {}, None)
add("commit", {"extra": 0}, None)
add("runQuery", {f"x{i:02}": i for i in range(17)}, response([unknown("", f"x{i:02}") for i in range(16)]))
add("bytes", "***", refusal(INVALID, path("transaction"), "TYPE_BYTES", 'Base64 decoding failed for "***"')[1])
add("value", {"integerValue": "oops"}, refusal(INVALID, path("writes", 0, "integer_value"), "TYPE_INT64", '"oops"')[1])
add("runQuery", {"structuredQuery": {"limit": 1.5}},
    response([refusal(INVALID, path("structured_query", "limit", "value"), "TYPE_INT32", "1.5")]))
prefix = ("structured_query", "where", "field_filter", "value")
for value, violation in [
    ({"stringValue": "x", "integerValue": "1"}, refusal(ONEOF, path(*prefix), "value_type", "stringValue")),
    ({"mapValue": {"fields": {"x": {"extra": 1}}}}, unknown(path(*prefix, "map_value", "fields", (0,)), "extra")),
]:
    add("runQuery", {"structuredQuery": {"where": {"fieldFilter": {"value": value}}}}, response([violation]))
for direction in ["bad", "日"*400]:
    add("runQuery", {"structuredQuery": {"orderBy": [{"direction": direction}]}},
        response([refusal(INVALID, path("structured_query", "order_by", 0, "direction"),
                          "type.googleapis.com/google.firestore.v1.StructuredQuery.Direction",
                          render((echo, Slice(json.dumps(direction, ensure_ascii=False)))))]))

timestamp = "type.googleapis.com/google.protobuf.Timestamp"
problem = "Illegal timestamp format; timestamps must end with 'Z' or have a valid timezone offset."
add("runQuery", {"readTime": "bad"}, response([
    refusal(INVALID, path("read_time"), timestamp, "Field 'readTime', " + problem)]))
add("value", {"timestampValue": "bad"}, refusal(
    INVALID, path("writes", 0, "timestamp_value"), timestamp, "Field 'timestampValue', " + problem)[1])
add("executePipeline", {"structuredPipeline": {"options": {"foo": {"oops": True}}}},
    response([unknown(path("structured_pipeline", "options", (0,)), "oops")]))

wire = "".join(json.dumps(case) + "\n" for case, _ in cases)
# serde_json collapses duplicate keys before check_body sees them.
wire += '{"method":"runQuery","body":{"extra":1,"extra":2}}\n'
add("runQuery", {"extra": 2}, response([unknown("", "extra")]))
result = subprocess.run([sys.argv[2], "google-json"], input=wire, text=True, capture_output=True, check=True)
lines = result.stdout.split("\n")
if len(lines) != len(cases)+1 or lines[-1]:
    raise AssertionError("Unexpected oracle row count")
for i, ((case, expected), line) in enumerate(zip(cases, lines)):
    if json.loads(line) != expected:
        raise AssertionError((i, case["method"], repr(expected)[:300], line[:300]))
print(f"Google JSON: {len(rows)} PICT rows, {len(cases)} oracle cases, 0 differences")
