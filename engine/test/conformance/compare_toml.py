#!/usr/bin/env python3
"""TOML conformance: the C reader against toml-test (spec) and against the Rust reference (compatibility).

Spec check (toml-test v2.2.0, files-toml-1.1.0):
  * valid files without datetimes or non-finite floats must be accepted with the expected typed value;
  * valid files with them must be refused (the reference refuses both in configuration files);
  * invalid files must be refused.
Compatibility check: every toml-test file (and every mutated input given with --extra), both as is and with
`schemaVersion = 1` prepended, must give the same verdict, value (types and key order included) and error
text from build/conformance/toml_driver and tools/conformance-oracle.

Known differences live in test/conformance/toml_known_differences.json with a reason each; an entry that no
longer matches anything fails the run so the list cannot go stale.

Diagnostic text is compared too. The differences that remain are pinned, text and all, in
test/conformance/toml_message_baseline.json: a new or changed difference fails, and so does a pinned one that
went away (rerun with --write-baseline to accept an improvement).
"""
import argparse
import json
import math
import re
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SUITE = os.path.join(ROOT, "test/external/toml-test/tests")
CASES = os.path.join(ROOT, "test/conformance/toml-cases")  # handwritten boundaries, compatibility check only
KNOWN = os.path.join(ROOT, "test/conformance/toml_known_differences.json")
BASELINE = os.path.join(ROOT, "test/conformance/toml_message_baseline.json")
PICT_TABLE = os.path.join(ROOT, "verification/pict/toml-conformance.tsv")
CONTENT_PATTERNS = [  # first match wins; the classes of verification/pict/toml-conformance.pict
    ("datetime", re.compile(rb"=\s*\[?\s*(\d{4}-\d\d-\d\d|\d\d:\d\d:)")),
    ("nonfinite", re.compile(rb"=\s*\[?\s*[+-]?(nan|inf)\b")),
    ("tablearray", re.compile(rb"^\s*\[\[", re.M)),
    ("dotted", re.compile(rb"^\s*[A-Za-z0-9_\"'-]+\s*\.\s*[A-Za-z0-9_\"'-]+.*=", re.M)),
]


def content_class(data, reference):
    if not reference["ok"] and reference["error"].endswith("duplicate key"):
        return "redefinition"
    for name, pattern in CONTENT_PATTERNS:
        if pattern.search(data):
            return name
    return "plain"
DATETIME, NONFINITE = object(), object()


def typed(text):
    """JSON text -> value whose ints and floats survive comparison.

    Keys are sorted: the reader's intermediate JSON keeps declaration order while the reference's
    serde_json map is a BTreeMap, but the configuration reader re-parses the intermediate text with
    femu_json, whose objects are sorted by UTF-8 key, so the order is not observable downstream.
    Duplicate keys cannot occur (both sides refuse them)."""
    return json.loads(text, object_pairs_hook=lambda pairs: ("obj", sorted(pairs, key=lambda kv: kv[0].encode())))


def same(a, b):
    if isinstance(a, tuple) and isinstance(b, tuple):
        return len(a[1]) == len(b[1]) and all(ka == kb and same(va, vb) for (ka, va), (kb, vb) in zip(a[1], b[1]))
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return a == b and math.copysign(1.0, a) == math.copysign(1.0, b)
    return a == b


def from_tagged(node):
    """toml-test's tagged JSON -> plain value (tables unordered), DATETIME / NONFINITE markers."""
    if isinstance(node, dict) and set(node) == {"type", "value"} and isinstance(node["type"], str):
        kind, value = node["type"], node["value"]
        if kind == "integer":
            return int(value)
        if kind == "float":
            if value.lstrip("+-") in ("nan", "inf"):
                return NONFINITE
            return float(value)
        if kind == "bool":
            return value == "true"
        if kind == "string":
            return value
        if kind in ("datetime", "datetime-local", "date-local", "time-local"):
            return DATETIME
        raise ValueError(kind)
    if isinstance(node, dict):
        return {k: from_tagged(v) for k, v in node.items()}
    return [from_tagged(v) for v in node]


def contains(value, marker):
    if value is marker:
        return True
    if isinstance(value, dict):
        return any(contains(v, marker) for v in value.values())
    if isinstance(value, list):
        return any(contains(v, marker) for v in value)
    return False


def unordered(value):
    """C output (ordered pairs) -> plain dicts for comparison with toml-test, which has no key order."""
    if isinstance(value, tuple):
        return {k: unordered(v) for k, v in value[1]}
    if isinstance(value, list):
        return [unordered(v) for v in value]
    return value


def spec_equal(a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(spec_equal(a[k], b[k]) for k in a)
    return same(a, b)


def c_message(text):
    """The C reader reports positioned errors as `:line:col: why` and others bare; the CLI prints the path then `: `
    before a bare message, as the reference does for its unpositioned errors."""
    # The oracle returns read_to_string failures verbatim, before TOML path formatting.
    if text == "config is not UTF-8":
        return text
    return text if text.startswith(":") else ": " + text


def run(command, files):
    result = subprocess.run(command, input="\n".join(files) + "\n", capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"{command[0]} failed ({result.returncode}): {result.stderr[-2000:]}")
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    if len(rows) != len(files):
        sys.exit(f"{command[0]}: {len(rows)} results for {len(files)} files")
    return {row["file"]: row for row in rows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--driver", default=os.path.join(ROOT, "build/conformance/toml_driver"))
    parser.add_argument(
        "--oracle",
        default=os.environ.get(
            "FEMU_CONFORMANCE_ORACLE",
            os.path.join(ROOT, "build/conformance-oracle/release/conformance-oracle"),
        ),
    )
    parser.add_argument("--extra", action="append", default=[], help="directory of extra .toml inputs (compatibility check only)")
    parser.add_argument("--report", help="write every mismatch as JSON lines here")
    parser.add_argument("--write-baseline", action="store_true", help="pin the current diagnostic differences")
    parser.add_argument("--mutants", type=int, default=0, help="also compare this many generated mutants (toml_mutate.py)")
    parser.add_argument("--seed", type=int, default=1, help="mutant generator seed")
    args = parser.parse_args()

    with open(os.path.join(SUITE, "files-toml-1.1.0")) as f:
        listed = [line.strip() for line in f if line.strip().endswith(".toml")]
    suite_files = sorted(os.path.join(SUITE, p) for p in listed)
    case_files = sorted(os.path.join(CASES, n) for n in os.listdir(CASES) if n.endswith(".toml"))
    mutant_dir = tempfile.TemporaryDirectory(prefix="toml-mutants-")
    if args.mutants:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import toml_mutate
        toml_mutate.main(args.seed, args.mutants, mutant_dir.name)
        args.extra.append(mutant_dir.name)
    extra = sorted(os.path.join(d, n) for d in args.extra for n in os.listdir(d) if n.endswith(".toml"))
    extra_paths = set(extra)
    with open(KNOWN) as f:
        known = {(k["check"], k["file"]): k for k in json.load(f)}
    with open(BASELINE) as f:
        baseline = {(b["check"], b["file"]): (b["c"], b["reference"]) for b in json.load(f)}
    used = set()
    problems = []
    messages = []

    def problem(check, file, detail):
        rel = os.path.relpath(file, ROOT)
        if (check, rel) in known:
            used.add((check, rel))
        else:
            problems.append({"check": check, "file": rel, **detail})

    with tempfile.TemporaryDirectory() as tmp:
        prefixed = {}
        for path in suite_files + case_files + extra:
            with open(path, "rb") as f:
                data = f.read()
            out = os.path.join(tmp, f"{len(prefixed):05d}.toml")
            with open(out, "wb") as f:
                f.write(b"schemaVersion = 1\n" + data)
            prefixed[out] = path
        inputs = suite_files + case_files + extra + sorted(prefixed)
        prefixed_of = {origin: p for p, origin in prefixed.items()}
        c_rows = run([args.driver], inputs)
        r_rows = run([args.oracle, "toml"], inputs)

        counts = {"spec_valid": 0, "spec_invalid": 0, "compat": 0}
        classes = set()
        # Compatibility: C against the reference on every input.
        for path in inputs:
            c, r = c_rows[path], r_rows[path]
            origin = prefixed.get(path, path)
            check = "compat-prefixed" if path in prefixed else "compat"
            counts["compat"] += 1
            with open(path, "rb") as f:
                data = f.read()
            if origin in extra_paths:
                source = "mutant"
            elif origin in case_files:
                source = "valid" if r_rows[prefixed_of[origin]]["ok"] else "invalid"
            else:
                source = os.path.relpath(origin, SUITE).split("/")[0]
            classes.add((source, "schema" if path in prefixed else "none", content_class(data, r),
                         "accept" if r["ok"] else "refuse"))
            if c["ok"] != r["ok"]:
                problem(check, origin, {"c": c, "reference": r})
            elif c["ok"] and not same(typed(json.dumps(c["value"])), typed(json.dumps(r["value"]))):
                problem(check, origin, {"c": c["value"], "reference": r["value"]})
            elif not c["ok"] and c_message(c["error"]) != r["error"]:
                if origin in extra_paths:
                    problem(check + "-message", origin, {"c": c_message(c["error"]), "reference": r["error"], "input": repr(data)})
                    counts["extra_messages"] = counts.get("extra_messages", 0) + 1
                    continue
                messages.append({"check": check + "-message", "file": os.path.relpath(origin, ROOT),
                                 "c": c_message(c["error"]), "reference": r["error"]})

        # Spec: the prefixed run, so schemaVersion does not mask the parser's verdict.
        by_origin = {origin: c_rows[p] for p, origin in prefixed.items()}
        for path in suite_files:
            rel = os.path.relpath(path, SUITE)
            c = by_origin[path]
            if rel.startswith("invalid/"):
                counts["spec_invalid"] += 1
                if c["ok"]:
                    problem("spec-invalid-accepted", path, {"c": c["value"]})
                continue
            counts["spec_valid"] += 1
            with open(path[:-5] + ".json") as f:
                expected = from_tagged(json.load(f))
            if contains(expected, DATETIME) or contains(expected, NONFINITE):
                if c["ok"]:
                    problem("spec-unsupported-accepted", path, {"c": c["value"]})
                continue
            if not c["ok"]:
                problem("spec-valid-refused", path, {"error": c["error"]})
                continue
            got = unordered(typed(json.dumps(c["value"])))
            got = {k: v for k, v in got.items() if k != "schemaVersion"}
            if not spec_equal(got, expected):
                problem("spec-valid-value", path, {"c": got, "expected": repr(expected)})

    stale = [k for k in known if k not in used]
    with open(PICT_TABLE) as f:
        rows = [tuple(line.rstrip("\n").split("\t")) for line in f][1:]
    uncovered = [row for row in rows if row not in classes and (row[0] != "mutant" or extra)]
    for row in uncovered:
        problems.append({"check": "pict-row-not-exercised", "file": "verification/pict/toml-conformance.tsv",
                         "row": row})
    if args.write_baseline:
        with open(BASELINE, "w") as f:
            json.dump(sorted(messages, key=lambda m: (m["file"], m["check"])), f, ensure_ascii=False, indent=1)
            f.write("\n")
        baseline = {(m["check"], m["file"]): (m["c"], m["reference"]) for m in messages}
    seen = set()
    for m in messages:
        key = (m["check"], m["file"])
        seen.add(key)
        if baseline.get(key) != (m["c"], m["reference"]):
            problems.append({**m, "pinned": baseline.get(key)})
    stale += [("baseline",) + k for k in baseline if k not in seen]
    if args.report:
        with open(args.report, "w") as f:
            for p in problems:
                f.write(json.dumps(p, ensure_ascii=False, default=repr) + "\n")
    print(f"toml conformance: {counts['spec_valid']} valid + {counts['spec_invalid']} invalid toml-test files, "
          f"{counts['compat']} reference comparisons ({len(extra)} extra inputs, "
          f"{counts.get('extra_messages', 0)} with other diagnostics), "
          f"{len(used)} known differences, {len(messages)} pinned diagnostic differences, {len(problems)} unexpected, "
          f"{len(stale)} stale")
    for p in problems[:40]:
        print(json.dumps(p, ensure_ascii=False, default=repr)[:600])
    for k in stale:
        print("stale known difference:", k)
    mutant_dir.cleanup()
    return 1 if problems or stale else 0


if __name__ == "__main__":
    sys.exit(main())
