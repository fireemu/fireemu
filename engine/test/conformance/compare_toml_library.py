"""Compare TOML library JSONL diagnostics, or check the Rust oracle alone."""

import argparse
from collections import Counter
import hashlib
import json
import math
import os
import re
from pathlib import Path
import subprocess

from toml_library_inputs import ROOT, inputs

KNOWN = Path(__file__).with_name("toml_library_known_differences.json")
FIELDS = {"structure": ("description", "expected", "unexpected", "context"),
          "document": ("stage", "message", "span")}


def normalize(value):
    if isinstance(value, list):
        return [normalize(v) for v in value]
    if not isinstance(value, dict):
        return value
    if value.keys() != {"type", "value"} or not isinstance(value["type"], str):
        return {k: normalize(v) for k, v in value.items()}
    kind, text = value["type"], value["value"]
    if kind == "float":
        number = float(text)
        text = "nan" if math.isnan(number) else number.hex()
    elif kind.startswith(("date", "time")):
        text = re.sub(r"\.(\d+)", lambda m: ("." + m[1][:9]).rstrip("0").rstrip("."), text)
    return kind, text


def require(condition, name, field):
    if not condition:
        raise ValueError(f"{name}: invalid {field}")


def validate(row, name, size):
    require(isinstance(row, dict) and row.keys() == {"id", "utf8", *FIELDS}
            and row["id"] == name and type(row["utf8"]) is bool, name, "frame")
    for part, fields in FIELDS.items():
        obj = row[part]
        if not row["utf8"]:
            require(obj is None, name, part)
            continue
        require(isinstance(obj, dict) and type(obj.get("ok")) is bool, name, part)
        if obj["ok"]:
            require(obj.keys() == ({"ok", "value"} if part == "document" else {"ok"}), name, part)
            continue
        require(obj.keys() == {"ok", *fields}, name, part)
        if part == "structure":
            require(isinstance(obj["description"], str), name, "description")
            items = obj["expected"]
            require(items is None or isinstance(items, list) and all(
                isinstance(item, dict) and item.keys() in ({"literal"}, {"description"})
                and isinstance(next(iter(item.values())), str) for item in items), name, "expected")
        else:
            require(obj["stage"] in ("structure", "table", "value")
                    and isinstance(obj["message"], str), name, "document error")
        for key in ("unexpected", "context") if part == "structure" else ("span",):
            span = obj[key]
            require(span is None or isinstance(span, list) and len(span) == 2
                    and all(type(n) is int for n in span) and 0 <= span[0] <= span[1] <= size, name, key)


def run(command, payload, cases):
    output = subprocess.run(command, input=payload, stdout=subprocess.PIPE, check=True).stdout
    lines = output.split(b"\n")
    require(len(lines) == len(cases) + 1 and not lines[-1], command[0], "line count")
    for (name, data), line in zip(cases, lines):
        row = json.loads(line.decode("utf8"))
        validate(row, name, len(data))
        yield row


def check_reference(row, data):
    name = row["id"]
    try:
        data.decode("utf8")
        valid = True
    except UnicodeDecodeError:
        valid = False
    require(row["utf8"] == valid, name, "UTF-8 verdict")
    if not valid:
        return "utf8"
    stage = row["document"].get("stage", "ok")
    require((stage == "structure") == (not row["structure"]["ok"]), name, "stage")
    anchors = {"boundary/empty": "ok", "boundary/bom": "ok", "boundary/duplicate": "table",
               "boundary/priority": "structure", "boundary/ordered": "value",
               "boundary/array-81": "structure", "boundary/key-81": "table"}
    if name in anchors:
        require(stage == anchors[name], name, "reference verdict")
    if name.startswith("pict/"):
        _, base, position, shape = name.split("/")
        if position not in ("cr", "nul"):
            if shape == "clean":
                require(stage == ("ok" if base == "structure" else base), name, "base stage")
            else:
                expected = {"none": None, "empty": [], "literal": [{"literal": "="}],
                            "description": [{"description": "value"}],
                            "mixed": [{"description": "value"}, {"literal": "]"}]}
                require(stage == "structure" and row["structure"]["expected"] == expected[shape],
                        name, "expectation")
    return stage


def differences(ref, native):
    if ref["utf8"] != native["utf8"]:
        return {"utf8": [ref["utf8"], native["utf8"]]}
    diff = {}
    if ref["utf8"]:
        for part, fields in FIELDS.items():
            left, right = ref[part], native[part]
            if part == "document" and left["ok"] and right["ok"]:
                if normalize(left["value"]) != normalize(right["value"]):
                    diff["document.value"] = [left["value"], right["value"]]
            for key in ("ok", *fields):
                if left.get(key) != right.get(key):
                    diff[f"{part}.{key}"] = [left.get(key), right.get(key)]
    return diff


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-only", action="store_true")
    parser.add_argument(
        "--oracle",
        default=os.environ.get(
            "FEMU_CONFORMANCE_ORACLE",
            str(ROOT / "build/conformance-oracle/release/conformance-oracle"),
        ),
    )
    parser.add_argument("--driver", default=ROOT / "build/conformance/toml_library_driver")
    parser.add_argument("--known", type=Path, default=KNOWN)
    parser.add_argument("--report", type=Path, help="Write differences as [oracle, native] pairs")
    args = parser.parse_args()
    cases = list(inputs())
    require(len(set(name for name, _ in cases)) == len(cases), "inputs", "unique IDs")
    payload = "".join(f"{name}\t{data.hex()}\n" for name, data in cases).encode()
    rows = list(run([args.oracle, "toml-diag"], payload, cases))
    stages = Counter(check_reference(row, data) for row, (_, data) in zip(rows, cases))
    print(f"{len(rows)} inputs", dict(Counter(name.split("/")[0] for name, _ in cases)), dict(stages))
    if args.oracle_only:
        return 0
    known = json.loads(args.known.read_text(encoding="utf8"))
    require(isinstance(known, dict), args.known, "baseline")
    for name, record in known.items():
        require(isinstance(record.get("reason"), str) and record["reason"].strip(), name, "reason")
    observed = {}
    counts = Counter()
    for ref, native, (name, data) in zip(rows, run([args.driver], payload, cases), cases):
        diff = differences(ref, native)
        if diff:
            counts.update(diff.keys())
            observed[name] = {"sha256": hashlib.sha256(data).hexdigest(), "fields": diff}
    if args.report:
        args.report.write_text(json.dumps(observed, indent=2, ensure_ascii=False) + "\n", encoding="utf8")
    print(f"{len(observed)} differing inputs", dict(counts))
    changed = {k for k in known.keys() & observed.keys()
               if observed[k] != {f: known[k].get(f) for f in ("sha256", "fields")}}
    for label, names in (("new", observed.keys() - known.keys()), ("changed", changed),
                         ("stale", known.keys() - observed.keys())):
        print(label, len(names), sorted(names)[:10])
    return int(bool(changed or observed.keys() != known.keys()))


if __name__ == "__main__":
    raise SystemExit(main())
