"""Compare URL/Origin layers with fireemu 0.79.4 (http::Uri acceptance, component extraction,
fireemu admission policies) and HTTP URI acceptance with Node's WHATWG URL parser."""
import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import random
import re
import subprocess
import sys

from compare_origin import NODE, ORACLE, WPT

HERE = Path(__file__).resolve().parent
URLS_DRIVER = HERE.parents[1] / "build" / "conformance" / "urls_driver"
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


def decode_c_extract(raw):
    ep = raw["push_endpoint"]
    if ep["ok"]:
        push_ep = {
            "ok": True,
            "host": bytes.fromhex(ep["host_hex"]).decode("utf-8"),
            "port": ep["port"],
            "authority": bytes.fromhex(ep["authority_hex"]).decode("utf-8"),
            "path": bytes.fromhex(ep["path_hex"]).decode("utf-8"),
        }
    else:
        push_ep = {
            "ok": False,
            "error": bytes.fromhex(ep["error_hex"]).decode("utf-8"),
        }
    return {
        "uri_is_absolute": raw["uri_is_absolute"],
        "host_without_port": bytes.fromhex(raw["host_without_port_hex"]).decode("utf-8"),
        "normalize_name": None if raw["normalize_name_hex"] is None else bytes.fromhex(raw["normalize_name_hex"]).decode("utf-8"),
        "push_endpoint": push_ep,
    }


# Targeted boundary probes covering every parse_push_endpoint error branch, http/https case folding,
# strict vs emulator push admission, and Origin vs push loopback differences. Run separately so the
# existing WPT + PICT + random corpus counts and WHATWG known-difference histogram stay unchanged.
POLICY_PROBES = [
    "",
    "https://example.com",
    "HTTPS://example.com/hook",
    "Http://localhost:8080/hook",
    "http://localhost",
    "http://localhost/",
    "http://localhost:80/a",
    "http://localhost:+80/a",
    "http://localhost:65535/a",
    "http://localhost:65536/a",
    "http://localhost:0/a",
    "http://localhost:abc/a",
    "http://localhost:/a",
    "http://127.0.0.1/hook",
    "http://127.0.0.2/hook",
    "http://[::1]/hook",
    "http://[::1]:8080/hook",
    "http://[::1]:+80/hook",
    "http://[::1]bad/hook",
    "http://[::1/hook",
    "http://::1/hook",
    "http://user@localhost/hook",
    "http://localhost/a#frag",
    "http://localhost#frag",
    "http://localhost/a b",
    "http://localhost\t/a",
    "http://example.com/hook",
    "http://LOCALHOST/hook",
    "https://localhost:443/hook",
    "http://127.0.0.1:8080?x=1",
]


def compare_batch(batch_values, refs, actual, layer_errors, uri_stats, max_print=10):
    errors = 0
    for i, v in enumerate(batch_values):
        ref_row = json.loads(refs[i])
        c_row = json.loads(actual[i])
        c_ext = decode_c_extract(c_row["extract"])
        c_pol = c_row["policy"]
        r_uri = ref_row["http_uri"]
        r_ext = ref_row["extract"]
        r_pol = ref_row["policy"]

        # Layer 1: http::Uri acceptance & component extraction consistency.
        if r_uri["accepted"]:
            uri_stats["http_uri_accepted"] += 1
            if r_uri["scheme"] is not None:
                uri_stats["with_scheme"] += 1
            if r_uri["authority"] is not None:
                uri_stats["with_authority"] += 1
            if r_uri["host"] is not None:
                uri_stats["with_host"] += 1
            if r_uri["port"] is not None:
                uri_stats["with_port"] += 1
            if r_uri["path_and_query"] is not None:
                uri_stats["with_path_and_query"] += 1
        expected_push_emu = bool(r_uri["accepted"] and r_uri["host"] is not None and r_uri["scheme"] in ("http", "https"))
        if expected_push_emu != r_pol["push_emulator"]:
            layer_errors["http_uri_consistency"] += 1
            errors += 1

        # Layer 2: Component extraction (C vs Rust).
        for field in ("uri_is_absolute", "host_without_port", "normalize_name", "push_endpoint"):
            if c_ext[field] != r_ext[field]:
                layer_errors[f"extract.{field}"] += 1
                if errors < max_print:
                    print(f"C mismatch extract.{field}", repr(v[:120]), repr(c_ext[field])[:200], repr(r_ext[field])[:200])
                errors += 1

        # Layer 3: Fireemu admission policies (C vs Rust).
        for field in ("push_emulator", "push_https", "push_local", "push_strict", "origin_local"):
            if c_pol[field] != r_pol[field]:
                layer_errors[f"policy.{field}"] += 1
                if errors < max_print:
                    print(f"C mismatch policy.{field}", repr(v[:120]), c_pol[field], r_pol[field], "http_uri=", r_uri)
                errors += 1

        # Cross-check C's two local push predicates against each other.
        if c_pol["push_local"] != c_ext["push_endpoint"]["ok"]:
            layer_errors["c_push_local_vs_parse"] += 1
            if errors < max_print:
                print("C push_local vs push_endpoint_parse mismatch", repr(v[:120]), c_pol["push_local"], c_ext["push_endpoint"])
            errors += 1
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=30000)
    parser.add_argument("--seed", type=int, default=793)
    parser.add_argument("--pict", type=Path, default=HERE.parents[1] / "verification/pict/url-validators.tsv")
    args = parser.parse_args()
    known = json.loads((HERE / "urls_known_differences.json").read_text())
    witnesses = [r["input"] if "input" in r else "http://a/" + "x" * (r["bytes"] - 9) for r in known.values()]
    values = inputs(args, witnesses)
    all_values = values + POLICY_PROBES
    payload = "".join(json.dumps(v) + "\n" for v in all_values).encode()
    refs = subprocess.check_output([ORACLE, "urls"], input=payload).splitlines()
    node_payload = "".join(json.dumps(v) + "\n" for v in values).encode()
    nodes = subprocess.check_output(["node", NODE], input=node_payload).splitlines()
    commands = "".join(f"U {v.encode().hex() or '-'}\n" for v in all_values)
    actual = subprocess.check_output([str(URLS_DRIVER)], input=("T\n" + commands).encode()).decode().splitlines()
    if list(map(int, actual[0].split())) != json.loads(refs[0]):
        sys.exit("OIDC tag length mismatch")
    if len(actual) != 1 + len(all_values) or len(refs) != len(all_values) + 1 or len(nodes) != len(values):
        sys.exit("unexpected output row count")

    pinned = list(known)
    counts = Counter()
    uri_stats = Counter()
    layer_errors = Counter()
    errors = compare_batch(all_values, refs[1:], actual[1:], layer_errors, uri_stats)

    for i, v in enumerate(values):
        # Spec comparison: http::Uri push admission vs Node WHATWG URL (existing known differences preserved).
        push = json.loads(refs[i + 1])["policy"]["push_emulator"]
        url = json.loads(nodes[i])
        differs = push != bool(url and url["protocol"] in ("http:", "https:"))
        key = classify(v, push) if differs else None
        if i < len(pinned) and key != pinned[i]:
            sys.exit(f"stale WHATWG witness {pinned[i]}: observed {key}")
        if differs:
            counts[key] += 1
            if key not in known and counts[key] <= 30:
                print("unexpected", key, push, repr(v[:120]))

    layered_checks = 9 * len(all_values) + 2
    print(
        f"layers: http::Uri accepted={uri_stats['http_uri_accepted']} "
        f"(scheme={uri_stats['with_scheme']} authority={uri_stats['with_authority']} "
        f"host={uri_stats['with_host']} port={uri_stats['with_port']} "
        f"path_and_query={uri_stats['with_path_and_query']}); "
        f"extract checks={4 * len(all_values)} mismatches={sum(v for k, v in layer_errors.items() if k.startswith('extract.'))}; "
        f"policy checks={5 * len(all_values) + 2} (incl. {len(POLICY_PROBES)} probes) "
        f"mismatches={sum(v for k, v in layer_errors.items() if k.startswith('policy.'))}"
    )
    print(
        f"inputs={len(values)} Rust checks={4 * len(values) + 2} layered checks={layered_checks} "
        f"C mismatches={errors} WHATWG differences={sum(counts.values())}",
        dict(counts),
    )
    if errors:
        sys.exit(f"C and reference disagree: {dict(layer_errors)}")
    if set(known) != set(counts):
        sys.exit(f"unexpected or stale classes: {set(known) ^ set(counts)}")


if __name__ == "__main__":
    main()
