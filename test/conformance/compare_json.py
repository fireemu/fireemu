#!/usr/bin/env python3
"""Checks the JSON parser and writer (native/json/femu_json.c) against JSONTestSuite and against the reference's
two JSON readers, through test/conformance/json_driver.c and tools/conformance-oracle (`json` and `f64` modes).

- Spec (RFC 8259, JSONTestSuite commit 1ef36fa0, build/external/JSONTestSuite): every y_ file must parse and every
  n_ file must be refused.
- Compatibility: on every JSONTestSuite file (test_parsing and test_transform) and on generated documents, the
  server must accept exactly what serde_json 1.0.157 accepts, and write back the same text (sorted keys, the last
  duplicate kept, serde_json's number formatting). The reference's own core parser (core_json.rs) is compared the
  same way. Differences are pinned in json_known_differences.json, each with the reason; a new difference fails,
  and so does a pinned one that is gone.
- Number formatting: femu_json_format_f64 must write every double exactly as serde_json does, on special values and
  on random bit patterns.

usage: compare_json.py [--generated N] [--doubles N] [--seed S]
"""
import argparse
import csv
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SUITE = os.path.join(ROOT, "build", "external", "JSONTestSuite")
DRIVER = os.path.join(ROOT, "build", "conformance", "json_driver")
ORACLE = os.environ.get(
    "FEMU_CONFORMANCE_ORACLE",
    os.path.join(ROOT, "build", "conformance-oracle", "release", "conformance-oracle"),
)
BASELINE = os.path.join(ROOT, "test", "conformance", "json_known_differences.json")


def run_lines(cmd, stdin_text):
    out = subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, check=True)
    return out.stdout.split("\n")[:-1]  # not splitlines(): serde_json leaves U+2028 unescaped


def native_results(paths):
    """{path: (core, serde)} from json_driver's two readings. Each is the written text, UNWRITABLE, or an Error."""
    rows = [json.loads(l) for l in run_lines([DRIVER, "json"], "".join(p + "\n" for p in paths))]

    def text(res):
        if not res["ok"]:
            return Error(res.get("message", f"byte {res.get('offset')}"))
        if "unwritable" in res:
            return UNWRITABLE
        return bytes.fromhex(res["text"]).decode("utf-8", "replace")
    return {r["file"]: (text(r["core"]), text(r["serde"])) for r in rows}


class Error(str):
    """A refusal, with serde_json's message or the core parser's error offset ("byte N")."""


UNWRITABLE = "<read, but holds an infinity that JSON cannot write>"


def oracle_results(paths):
    rows = [json.loads(l) for l in run_lines([ORACLE, "json"], "".join(p + "\n" for p in paths))]
    out = {}
    for r in rows:
        v = r["value"]
        serde = v["serde"]["text"] if v["serde"]["ok"] else Error(v["serde"]["error"])
        core = v["core"]
        if core["ok"]:
            core = core["text"]
        else:
            m = re.match(r"invalid JSON at byte (\d+)", core["error"])
            core = Error(f"byte {m.group(1)}" if m else core["error"])
        out[r["file"]] = (serde, core)
    return out


# --- generated documents ---

NUMBERS = ["0", "-0", "1", "-1", "0.0", "-0.0", "1.5", "1e2", "1E+2", "1e-2", "1.0e0", "123456789012345678",
           "9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
           "18446744073709551615", "18446744073709551616", "1e308", "1.7976931348623157e308", "1.8e308", "1e400",
           "-1e400", "5e-324", "4e-324", "2e-324", "1e-400", "0.1", "0.30000000000000004", "1e16", "1e15",
           "123456789012345678901234567890", "0.000001", "0.00001", "1e-5", "1e-7", "100000000000000000000",
           "2.2250738585072014e-308", "2.2250738585072011e-308", "9007199254740993", "1.00000000000000011102230246251565404236316680908203125"]
STRINGS = ['""', '"a"', '"\\u0000"', '"\\ud83d\\ude00"', '"\\ud83d"', '"\\ude00"', '"\\u00e9"', '"é"', '"\\/"',
           '"\\b\\f\\n\\r\\t"', '"\\"\\\\"', '"\\uFFFF"', '"\\uDBFF\\uDFFF"', '"tab\there"', '" "']


def gen_value(rng, depth):
    k = rng.random()
    if depth > 3 or k < 0.45:
        c = rng.random()
        if c < 0.5:
            return rng.choice(NUMBERS)
        if c < 0.85:
            return rng.choice(STRINGS)
        return rng.choice(["true", "false", "null"])
    if k < 0.7:
        return "[" + ",".join(gen_value(rng, depth + 1) for _ in range(rng.randint(0, 4))) + "]"
    keys = [rng.choice(['"a"', '"b"', '"\\u0061"', '"é"', '""', '"z"', '"A"', '"\\ud83d\\ude00"']) for _ in range(rng.randint(0, 4))]
    return "{" + ",".join(f"{key}:{gen_value(rng, depth + 1)}" for key in keys) + "}"


def generated_docs(rng, n):
    docs = []
    for depth in (63, 64, 65, 127, 128, 129):
        docs.append("[" * depth + "]" * depth)
        docs.append('{"a":' * depth + "1" + "}" * depth)
    for _ in range(n):
        doc = gen_value(rng, 0)
        ws = rng.choice(["", " ", "\n", "\t", "\r\n "])
        if rng.random() < 0.1:
            doc = ws + doc + ws
        if rng.random() < 0.05:
            doc = doc + rng.choice([" x", ",", "]", " 1", "\x00"])
        docs.append(doc)
    return docs


# --- doubles ---

def special_doubles():
    vals = [0.0, -0.0, 5e-324, -5e-324, 2.2250738585072014e-308, 2.225073858507201e-308, 1.7976931348623157e308,
            1e-5, 9.999999999999999e-6, 1e16, 9999999999999998.0, 1e15, 1e-7, 0.1, 0.2, 0.3, 1 / 3, 2 / 3, 1.5,
            123456789.0, 1e21, 1e22, 1e23, 9007199254740992.0, 9007199254740993.0, 4.35, 0.000012345678901234568]
    for e in range(-325, 309):
        for m in (1.0, 9.999999999999999, 5.0, 2.5):
            try:
                vals.append(float(f"{m}e{e}"))
            except OverflowError:
                pass
    return [struct.unpack("<Q", struct.pack("<d", v))[0] for v in vals]


def random_doubles(rng, n):
    out = []
    for _ in range(n):
        c = rng.random()
        if c < 0.6:
            bits = rng.getrandbits(64)
        elif c < 0.8:  # exponents near the plain/scientific boundaries
            exp = rng.choice(list(range(1000, 1060)) + list(range(1030, 1080)))
            bits = (rng.getrandbits(1) << 63) | (exp << 52) | rng.getrandbits(52)
        else:  # short decimals
            bits = struct.unpack("<Q", struct.pack("<d", float(f"{rng.randint(1, 99999)}e{rng.randint(-30, 30)}")))[0]
        if (bits >> 52) & 0x7FF == 0x7FF:  # NaN and the infinities are not written
            continue
        out.append(bits)
    return out


def compare_doubles(bits_list):
    with tempfile.TemporaryDirectory(prefix="json-f64-") as tmp:
        path = os.path.join(tmp, "doubles.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("".join(f"{b:016x}\n" for b in bits_list))
        with open(path, encoding="utf-8") as f:
            native = subprocess.run([DRIVER, "f64"], stdin=f, capture_output=True, text=True, check=True).stdout.split("\n")[:-1]
        ref = json.loads(run_lines([ORACLE, "f64", path], "")[0])["value"]
    bad = [(b, n, r) for b, n, r in zip(bits_list, native, ref) if n != r]
    return len(bits_list), bad


# --- classifying the differences from serde_json ---
# json_known_differences.json: {"<core_json|serde_json|spec>": {"files": [suite files], "classes": [classes], "why": ...}}
# Each class is a known, explained way the server's serde reading differs from serde_json 1.0.157 as the reference
# builds it. A difference no class explains fails. The classes are listed in json_known_differences.json with the
# reason; a class that no longer occurs is reported, so the list stays current.

def tokens(text):
    """The document as Python reads it, numbers kept as their source text, objects as sorted dicts keeping the last
    duplicate (as both readers do). None when Python refuses it."""
    try:
        return json.loads(text, parse_float=lambda t: ("num", t), parse_int=lambda t: ("num", t),
                          parse_constant=lambda t: ("num", t), object_pairs_hook=lambda kv: dict(sorted(dict(kv).items())))
    except (ValueError, RecursionError):
        return None


def leaves(src, server, serde, out):
    """Pairs of differing leaves: (source number text, server text, serde_json text)."""
    if isinstance(src, dict):
        for k in src:
            leaves(src[k], server[k], serde[k], out)
    elif isinstance(src, list):
        for x, y, z in zip(src, server, serde):
            leaves(x, y, z, out)
    elif server != serde:
        out.append((src[1] if isinstance(src, tuple) else src, server, serde))


def depth(text):
    d = best = 0
    in_str = esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            d += 1
            best = max(best, d)
        elif ch in "]}":
            d -= 1
    return best


def classify_value(doc, server, serde):
    src = tokens(doc)
    sv = json.loads(server, parse_float=lambda t: ("num", t), parse_int=lambda t: ("num", t))
    rv = json.loads(serde, parse_float=lambda t: ("num", t), parse_int=lambda t: ("num", t))
    if src is None:
        return "unexplained"
    out = []
    try:
        leaves(src, sv, rv, out)
    except (KeyError, TypeError, IndexError):
        return "unexplained"
    classes = set()
    for token, a, b in out:
        if not (isinstance(a, tuple) and isinstance(b, tuple)):
            return "unexplained"
        exact = float(token)
        if float(a[1]) == exact and float(b[1]) != exact:
            classes.add("serde_json rounds this decimal to a neighbouring double")
        else:
            classes.add("unexplained")
    return " + ".join(sorted(classes)) if classes else "unexplained"


def pict_inputs():
    path = os.path.join(ROOT, "verification", "pict", "json-serde-diagnostics.tsv")
    with open(path, encoding="ascii") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            kind = row["Kind"]
            prefix, suffix = {"Root": (b"", b""), "Array": (b"[", b"]"),
                              "Object": (b'{"a":', b"}")}[row["Shape"]]
            before, after = {"Start": (b"", b""), "LF": (b"\n", b""), "CRLF": (b"\r\n", b""),
                             "Multibyte": ('["é",'.encode(), b"]")}[row["Position"]]
            body = {"Eof": b"", "Ident": b"tr!", "Number": b"01", "Escape": b'"\\x"',
                    "Unicode": b'"\xe2\x82"', "Depth": b"[" * 128 + b"]" * 128,
                    "Trailing": b"null", "Valid": b"0"}[kind]
            doc = prefix + before + body
            if kind != "Eof":
                doc += after + suffix
            yield doc + (b"!" if kind == "Trailing" else b"")


def mutations(doc, rng):
    i = rng.randrange(len(doc)) if doc else 0
    byte = rng.randrange(256)
    if doc and doc[i] == byte:
        byte ^= 1
    new = bytes([byte])
    yield doc[:i] + new + doc[i:]
    if doc:
        yield doc[:i] + doc[i + 1:]
        yield doc[:i] + new + doc[i + 1:]
        yield doc[:rng.randrange(len(doc))]


def diagnostic_rows(program, frames, count):
    rows = run_lines([program, "diagnostics"], frames)
    if len(rows) != count:
        raise ValueError(f"{program}: expected {count} diagnostic rows, got {len(rows)}")
    for row in rows:
        status, kind, category, line, column, payload = row.split()
        size, hex_text = payload.split(":")
        display = bytes.fromhex(hex_text)
        if len(display) != int(size):
            raise ValueError("incorrect Display length")
        yield status, kind, category, int(line), int(column), display.decode()


def check_driver_frames():
    # Use complete frames on both sides of the driver's 4 MiB input limit.
    limit = 1 << 22
    for n in (limit, limit + 1):
        frame = f"{n}:" + "20" * (n - 1) + "31\n"
        result = subprocess.run([DRIVER, "diagnostics"], input=frame, capture_output=True, text=True)
        expected = (0, "ok - - 0 0 0:\n") if n == limit else (2, "")
        if (result.returncode, result.stdout) != expected:
            raise ValueError(f"incorrect frame handling at {n} bytes")
    for frame in (":\n", "1!ff\n", "2:ff\n", "1:ffff\n", "1:fax", "1:ag\n", "1:ga\n"):
        result = subprocess.run([DRIVER, "diagnostics"], input=frame, capture_output=True, text=True)
        if result.returncode != 2 or result.stdout:
            raise ValueError("invalid diagnostic frame was not rejected")


def compare_diagnostics(inputs, seed, note):
    check_driver_frames()
    pict = list(pict_inputs())
    originals = inputs + pict
    rng = random.Random(seed)
    mutants = [m for doc in originals for m in mutations(doc, rng)]
    raw = b'{"$serde_json::private::RawValue":1}'
    cases = originals + mutants + [raw]
    frames = "".join(f"{len(b)}:{b.hex()}\n" for b in cases)
    fields = ("status", "kind", "category", "line", "column", "display")
    differences = 0
    for doc, native, oracle in zip(cases, diagnostic_rows(DRIVER, frames, len(cases)),
                                    diagnostic_rows(ORACLE, frames, len(cases))):
        if native == oracle:
            continue
        differences += 1
        if (doc == raw and native == ("ok", "-", "-", 0, 0, "") and
                oracle == ("err", "Message", "Data", 1, 35,
                           "invalid type: integer `1`, expected raw value at line 1 column 35")):
            note("diagnostics", None, "reserved RawValue key with integer 1")
            continue
        for field, a, b in zip(fields, native, oracle):
            if a != b:
                note("diagnostics", None, f"{doc[:80].hex()} {field}: {a!r} / {b!r}")
    print(f"diagnostics: {len(cases)} inputs ({len(pict)} PICT, {len(mutants)} mutations), {differences} different")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--generated", type=int, default=5000)
    ap.add_argument("--doubles", type=int, default=200000)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    rng = random.Random(args.seed)

    suite_files = []
    for sub in ("test_parsing", "test_transform"):
        d = os.path.join(SUITE, sub)
        suite_files += sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".json"))
    with tempfile.TemporaryDirectory(prefix="json-gen-") as tmp:
        gen_files = []
        for i, doc in enumerate(generated_docs(rng, args.generated)):
            p = os.path.join(tmp, f"gen-{i:05d}.json")
            with open(p, "w", encoding="utf-8", newline="") as f:
                f.write(doc)
            gen_files.append(p)
        files = suite_files + gen_files
        native = native_results(files)
        ref = oracle_results(files)
        docs = {}
        inputs = []
        for p in files:
            with open(p, "rb") as f:
                inputs.append(f.read())
                docs[p] = inputs[-1].decode("utf-8", "replace")

    def label(p):
        if p is None:
            return "diagnostic input"
        return os.path.relpath(p, SUITE) if p in suite_files else "generated: " + json.dumps(docs[p])[:70]

    with open(BASELINE, encoding="utf-8") as f:
        base = json.load(f)
    failures = 0
    seen = {}

    def note(kind, p, detail):
        nonlocal failures
        allowed = base.get(kind, {})
        key = os.path.relpath(p, SUITE) if p in suite_files else None
        if (key and key in allowed.get("files", [])) or detail in allowed.get("classes", []):
            seen.setdefault(kind, set()).add(key or detail)
            return
        failures += 1
        print(f"FAIL {kind}: {label(p)} ({detail})")

    # spec: RFC 8259 as JSONTestSuite states it, on the serde reading (request bodies)
    for p in suite_files:
        name = os.path.basename(p)
        if "test_parsing" not in p:
            continue
        if name.startswith("y_") and isinstance(native[p][1], Error):
            note("spec", p, "must parse")
        if name.startswith("n_") and not isinstance(native[p][1], Error):
            note("spec", p, "must be refused")
    # the reference's core parser: the same verdict and the same value
    offset_only = []
    for p in files:
        (core, _), (_, ref_core) = native[p], ref[p]
        if core == UNWRITABLE and not isinstance(ref_core, Error) and "<non-finite" in ref_core:
            continue
        if isinstance(core, Error) and isinstance(ref_core, Error):
            # Both refuse. The error offset is informational: only rt_task_json_failure shows it, and only when it is
            # the first byte. Inside a string the server points at the string, json.rs after the bad escape.
            if core != ref_core:
                offset_only.append(p)
            continue
        if core != ref_core or isinstance(core, Error) != isinstance(ref_core, Error):
            note("core_json", p, f"server {str(core)[:60]} / core_json {str(ref_core)[:60]}")
    # serde_json: the same value, or a refusal with the same message; else a class from the baseline
    for p in files:
        (_, server), (ref_serde, _) = native[p], ref[p]
        if isinstance(server, Error) or isinstance(ref_serde, Error):
            if server != ref_serde or isinstance(server, Error) != isinstance(ref_serde, Error):
                note("serde_json", p, f"unexplained: server {str(server)[:60]} / serde_json {str(ref_serde)[:60]}")
        elif server != ref_serde:
            note("serde_json", p, classify_value(docs[p], server, ref_serde))

    compare_diagnostics(inputs, args.seed, note)
    total, bad_doubles = compare_doubles(special_doubles() + random_doubles(rng, args.doubles))
    for b, n, r in bad_doubles[:10]:
        print(f"FAIL f64 {b:016x}: server {n!r} serde_json {r!r}")
    failures += len(bad_doubles)
    for kind, entry in base.items():
        if not entry.get("why", "").strip():
            print(f"FAIL {kind}: pinned without a reason")
            failures += 1
        for item in entry.get("files", []) + entry.get("classes", []):
            if item not in seen.get(kind, set()):
                print(f"STALE {kind}: {item} no longer occurs")
                failures += 1
    ys = sum(1 for p in suite_files if os.path.basename(p).startswith("y_"))
    ns = sum(1 for p in suite_files if os.path.basename(p).startswith("n_"))
    print(f"JSONTestSuite: {len(suite_files)} files ({ys} y_ must parse, {ns} n_ must be refused); generated: "
          f"{len(gen_files)}; each compared with core_json and serde_json")
    for kind in sorted(seen):
        print(f"  pinned {kind}: {', '.join(sorted(seen[kind]))}")
    print(f"core_json: {len(offset_only)} refusals at a different error offset (not shown to clients)")
    print(f"doubles: {total} compared with serde_json, {len(bad_doubles)} different")
    print(f"{failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
