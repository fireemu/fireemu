"""Compare URL predicates and Host transformations with fireemu 0.79.3, and HTTP URI acceptance with Node."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import random
import re
import subprocess
import sys

from compare_origin import DRIVER, NODE, ORACLE, WPT

HERE = Path(__file__).resolve().parent
AXES = {
    "Scheme": dict(http="http://", https="https://", upper="HtTpS://", custom="x+1.-:", digit="1:", short="http:", missing=""),
    "User": dict(none="", password="u:p@", escaped="u%40@", repeated="a@b@"),
    "Host": dict(dns="example.org", upper="EXAMPLE", dot="a.", empty="", ipv6="[::1]", bare="::1", broken="[::", escaped="%61", unicode="例.jp", ipv4="127.0.0.256", space="x y", control="a\tb"),
    "Port": dict(none="", empty=":", zero=":0", normal=":443", max=":65535", overflow=":65536", plus=":+80", text=":foo"),
    "Tail": dict(none="", path="/x", query="?a=b", fragment="#f", space="/a b", control="/\x00", unicode="/例", escape="/%xx"),
}


def expand(row):
    scheme, user, host, port, tail = (axis[row[key]] for key, axis in AXES.items())
    return [scheme + user + host + port + tail, host + port, host]


def inputs(args, witnesses):
    wpt = [r["input"] for r in json.loads(Path(WPT).read_text()) if isinstance(r, dict)]
    with args.pict.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    print(f"WPT={len(wpt)} PICT={len(rows)} random={args.count} seed={args.seed}")
    values = list(witnesses) + wpt + [v for row in rows for v in expand(row)]
    values += ["", ".", "a..", "_A-b.", "a..b", "x:", "a+b.c-d:", "a\n:"]
    values += ["A" * n + dot for n in (252, 253, 254) for dot in ("", ".")]
    values += ["http://a/" + "x" * (n - 9) for n in (65533, 65534)]
    rng = random.Random(args.seed)
    choices = [list(axis.values()) for axis in AXES.values()]
    for i in range(args.count):
        scheme, user, host, port, tail = map(rng.choice, choices)
        token = "".join(rng.choices("abAZ09-._%+:@[]/例\t\r\n\x00 ", k=rng.randrange(12)))
        values.append((scheme + user + host + token + port + tail, host + token + port,
                       token + "://" + host, scheme + user + host + port + tail + token)[i % 4])
    return values


def classify(value, rust):
    # Mixed inputs count once, under the first matching difference.
    authority = re.split(r"[/#?]", value.partition("://")[2], 1)[0]
    host = authority.rsplit("@", 1)[-1]
    if rust:
        if "[" in host or "]" in host:
            return "brackets"
        name, sep, port = host.partition(":")
        if not name:
            return "empty-host"
        if sep and port:
            if re.fullmatch(r"\+[0-9]+", port):
                return "plus-port"
            if not port.isdigit():
                return "port-text"
            if len(port.lstrip("0")) > 5 or int(port.lstrip("0") or "0") > 65535:
                return "overflow"
        if any(label.startswith("xn--") for label in name.lower().split(".")):
            return "idna"
        if re.search(r"(?:^|\.)(?:[0-9]+|0x[0-9a-f]*)\.?$", name, re.I):
            return "ipv4"
    else:
        if len(value.encode()) > 65534:
            return "length"
        if any(ord(c) <= 32 or ord(c) == 127 for c in value):
            return "whitespace"
        if "\\" in value or not re.match(r"^https?://[^/?#]", value, re.I):
            return "slashes"
        if any(c in authority.rpartition("@")[0] for c in "[]"):
            return "userinfo"
        if not authority.isascii():
            return "unicode"
        if "%" in host:
            return "percent"
        if re.search(r'["<>^\x60{|}]', value):
            return "escaping"
    return "unknown"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=30000)
    parser.add_argument("--seed", type=int, default=793)
    parser.add_argument("--pict", type=Path, default=HERE.parents[1] / "verification/pict/url-validators.tsv")
    args = parser.parse_args()
    known = json.loads((HERE / "urls_known_differences.json").read_text())
    witnesses = [r["input"] if "input" in r else "http://a/" + "x" * (r["bytes"] - 9) for r in known.values()]
    values = inputs(args, witnesses)
    payload = "".join(json.dumps(v) + "\n" for v in values).encode()
    refs = subprocess.check_output([ORACLE, "urls"], input=payload).splitlines()
    nodes = subprocess.check_output(["node", NODE], input=payload).splitlines()
    commands = "".join(f"{mode} {v.encode().hex()}\n" for v in values for mode in "IAHG")
    actual = subprocess.check_output([DRIVER, "urls"], input=("T\n" + commands).encode()).decode().splitlines()
    if list(map(int, actual[0].split())) != json.loads(refs[0]):
        sys.exit("OIDC tag length mismatch")
    if len(actual) != 1 + 4 * len(values) or len(refs) != len(values) + 1 or len(nodes) != len(values):
        sys.exit("unexpected output row count")
    pinned = list(known)
    counts = Counter()
    errors = 0
    for i, v in enumerate(values):
        absolute, push, stripped, normalized = json.loads(refs[i + 1])
        expected = [str(int(absolute)), str(int(push)), stripped.encode().hex(),
                    "-" if normalized is None else normalized.encode().hex()]
        got = actual[1 + 4 * i:5 + 4 * i]
        if got != expected:
            if errors < 10:
                print("C mismatch", repr(v[:120]), str(got)[:200], str(expected)[:200])
            errors += 1
        url = json.loads(nodes[i])
        differs = push != bool(url and url["protocol"] in ("http:", "https:"))
        key = classify(v, push) if differs else None
        if i < len(pinned) and key != pinned[i]:
            sys.exit(f"stale WHATWG witness {pinned[i]}: observed {key}")
        if differs:
            counts[key] += 1
            if key not in known and counts[key] <= 30:
                print("unexpected", key, push, repr(v[:120]))
    print(f"inputs={len(values)} Rust checks={4*len(values)+2} C mismatches={errors} WHATWG differences={sum(counts.values())}", dict(counts))
    if errors:
        sys.exit("C and reference disagree")
    if set(known) != set(counts):
        sys.exit(f"unexpected or stale classes: {set(known) ^ set(counts)}")


if __name__ == "__main__":
    main()
