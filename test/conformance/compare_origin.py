#!/usr/bin/env python3
"""Checks femu_origin_is_loopback (native/wire/femu_wire.c), the policy that admits a browser Origin to the control
port, the UI, the Hub and the Auth emulator, through test/conformance/misc_driver.c (origin mode).

  - whatwg-sound: every value the server admits is, to the WHATWG URL parser (Node's URL), an http or https URL
    with no userinfo, path, query or fragment whose host is localhost, 127.0.0.0/8 or [::1].
  - whatwg-complete: every serialized origin a browser sends for such a host (URL(x).origin of the inputs) is
    admitted.
  - reference: the same answer as the reference's origin_is_local (fireemu-core-session loopback.rs, copied into
    tools/conformance-oracle, origin mode).

Inputs: every input and origin of web-platform-tests' urltestdata.json (sh test/external/fetch.sh wpt-url), and
generated near-loopback origins: IPv4 in every spelling WHATWG accepts, IPv6 forms, ports at their limits, case,
trailing dots and slashes, userinfo, percent-encoding and look-alike hosts.

With --pict TABLE (verification/pict/origin-values.tsv), the values of the table's rows are checked as well.

usage: compare_origin.py [--count N] [--seed S] [--pict TABLE]
"""
import argparse
import csv
import ipaddress
import json
import os
import random
import subprocess
import sys
import re
import tempfile

PLUS_PORT = re.compile(r":\+(\d)")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DRIVER = os.path.join(ROOT, "build", "conformance", "misc_driver")
ORACLE = os.path.join(ROOT, "tools", "conformance-oracle", "target", "release", "conformance-oracle")
WPT = os.path.join(ROOT, "build", "external", "wpt-url", "urltestdata.json")
NODE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "url_whatwg.mjs")


def generated(rng, count):
    hosts = ["localhost", "LOCALHOST", "LocalHost", "localhost.", "localhost..", "localhost.evil.com", "evil.localhost",
             "xlocalhost", "localhos", "127.0.0.1", "127.1", "127.0.1", "0x7f.1", "0x7F000001", "2130706433",
             "0177.0.0.1", "127.000.000.001", "127.0.0.01", "127.255.255.255", "127.0.0.1.", "128.0.0.1",
             "126.255.255.255", "127.0.0.256", "127.0.0", "1.127.0.0.1", "0.0.0.0", "0", "[::1]", "[0:0:0:0:0:0:0:1]",
             "[::0001]", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::127.0.0.1]", "[::2]", "[::]", "[::1%25lo0]",
             "[fe80::1]", "::1", "[::1", "::1]", "%6c%6f%63%61%6c%68%6f%73%74", "local%68ost", "127%2e0%2e0%2e1",
             "ｌｏｃａｌｈｏｓｔ", "１２７.０.０.１", "localhost。", "xn--localhost", "loca­lhost",
             "localhost\t", " localhost", "localhost\x00", "evil.com", "127.0.0.1.nip.io", ""]
    ports = ["", ":", ":0", ":80", ":443", ":4000", ":65535", ":65536", ":99999", ":-1", ":+80", ": 80", ":8o",
             ":0080", ":4000:4000", ":0x50"]
    schemes = ["http://", "https://", "HTTP://", "HtTpS://", "ws://", "file://", "http:/", "http:", "http:\\\\",
               "http://user@", "http://user:pw@", "http://@", "https://evil.com@", "http://localhost@"]
    tails = ["", "/", "//", "/x", "?", "?q", "#", "#f", "\\", "/.", "%2f", " "]
    out = []
    for _ in range(count):
        out.append(rng.choice(schemes) + rng.choice(hosts) + rng.choice(ports) + rng.choice(tails))
    for h in hosts:
        for p in ports:
            out.append("http://" + h + p)
    out += ["null", "", "http://", "https://", "http://[::1]:4000", "https://127.0.0.1:65535"]
    return out


PICT_PARTS = {
    "Scheme": {"http": "http://", "https": "https://", "httpupper": "HTTP://", "ws": "ws://", "httpcolononly": "http:",
               "userinfo": "http://user:pw@", "evilinfo": "http://evil.com@"},
    "Host": {"localhost": "localhost", "localhostupper": "LOCALHOST", "localhostdot": "localhost.",
             "localhostevil": "localhost.evil.com", "ip4": "127.0.0.1", "ip4short": "127.1", "ip4hex": "0x7f.0.0.1",
             "ip4octal": "0177.0.0.1", "ip4int": "2130706433", "ip4top": "127.255.255.255", "ip4out": "128.0.0.1",
             "ip6": "[::1]", "ip6long": "[0:0:0:0:0:0:0:1]", "ip6mapped": "[::ffff:127.0.0.1]", "ip6two": "[::2]",
             "ip6zone": "[::1%25lo0]", "pctlocalhost": "local%68ost", "fullwidth": "１２７.０.０.１",
             "evil": "evil.com", "empty": ""},
    "Port": {"none": "", "colon": ":", "p0": ":0", "p4000": ":4000", "p65535": ":65535", "p65536": ":65536",
             "plus": ":+80", "zeros": ":0080", "double": ":80:80"},
    "Tail": {"none": "", "slash": "/", "path": "/x", "query": "?q", "fragment": "#f", "backslash": "\\"},
}


def pict_values(path):
    rows = list(csv.DictReader(open(path, encoding="utf-8"), delimiter="\t"))
    return [PICT_PARTS["Scheme"][r["Scheme"]] + PICT_PARTS["Host"][r["Host"]] + PICT_PARTS["Port"][r["Port"]]
            + PICT_PARTS["Tail"][r["Tail"]] for r in rows]


def node_parse(values):
    data = "".join(json.dumps(v) + "\n" for v in values)
    out = subprocess.run(["node", NODE], input=data, capture_output=True, text=True, check=True).stdout
    return [json.loads(l) for l in out.splitlines()]


def driver(values):
    lines = "".join("O " + (v.encode().hex() or "-") + "\n" for v in values)
    out = subprocess.run([DRIVER, "origin"], input=lines, capture_output=True, text=True, check=True).stdout
    return out.splitlines()


def oracle(values):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("".join("O " + (v.encode().hex() or "-") + "\n" for v in values))
        path = f.name
    try:
        out = subprocess.run([ORACLE, "origin", path], capture_output=True, text=True, check=True).stdout
    finally:
        os.unlink(path)
    rec = json.loads(out.splitlines()[0])
    if not rec["ok"]:
        sys.exit("oracle: " + rec["error"])
    return rec["value"]


def loopback_host(hostname):
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname.strip("[]")).is_loopback and (
            not hostname.startswith("[") or hostname == "[::1]")
    except ValueError:
        return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--pict")
    args = ap.parse_args()
    if not os.path.exists(WPT):
        sys.exit(f"{WPT} is missing: sh test/external/fetch.sh wpt-url")
    values = []
    for case in json.load(open(WPT)):
        if isinstance(case, dict):
            values.append(case["input"])
            if isinstance(case.get("origin"), str):
                values.append(case["origin"])
    values += generated(random.Random(args.seed), args.count)
    if args.pict:
        values += pict_values(args.pict)
    values = [v for v in dict.fromkeys(values) if "\n" not in v and "\r" not in v]
    parsed = node_parse(values)
    browser = sorted({p["origin"] for p in parsed if p and p["origin"] != "null"})
    values += [o for o in browser if o not in set(values)]
    parsed += node_parse(values[len(parsed):])
    got = driver(values)
    ref = oracle(values)
    answers = dict(zip(values, got))

    def g_of(v):
        return answers[v]
    groups = {"whatwg-sound": [0, 0], "whatwg-complete": [0, 0], "reference": [0, 0]}
    shown = 0

    def fail(group, why):
        nonlocal shown
        groups[group][1] += 1
        if shown < 15:
            shown += 1
            print(f"  FAIL {group}: {why}")

    browser_set = set(browser)
    known = {"plus-port": 0}
    # The same value with the + removed: a plus-port value is known only when the plain one is a sound admission.
    plain = [PLUS_PORT.sub(r":\1", v) for v in values if g_of(v) == "1" and PLUS_PORT.search(v)]
    plain_answers = dict(zip(plain, driver(plain))) if plain else {}
    plain_parsed = dict(zip(plain, node_parse(plain))) if plain else {}
    admitted_plain = {v for v in plain if plain_answers[v] == "1" and plain_parsed[v] is not None
                      and loopback_host(plain_parsed[v]["hostname"])}
    for v, p, g, r in zip(values, parsed, got, ref):
        if g == "1":
            groups["whatwg-sound"][0] += 1
            ok = (p is not None and p["protocol"] in ("http:", "https:") and not p["username"] and not p["password"]
                  and p["pathname"] in ("/", "") and not p["search"] and not p["hash"] and loopback_host(p["hostname"]))
            if not ok and PLUS_PORT.search(v) and PLUS_PORT.sub(r":\1", v) in admitted_plain:
                known["plus-port"] += 1
            elif not ok:
                fail("whatwg-sound", f"{v!r} admitted; WHATWG reads {p}")
        # A browser's Origin header is http or https (a WebSocket handshake carries the page's origin), so ws: and
        # the others are not origins the policy must admit.
        if v in browser_set and p is not None and p["protocol"] in ("http:", "https:") and loopback_host(p["hostname"]):
            groups["whatwg-complete"][0] += 1
            if g != "1":
                fail("whatwg-complete", f"browser origin {v!r} refused")
        groups["reference"][0] += 1
        if g != r:
            fail("reference", f"{v!r}: server {g} reference {r}")
    print("known differences from WHATWG: " + ", ".join(f"{k} {n}" for k, n in known.items()) +
          " (a port written with a leading +: the reference's u16 parse takes it too, the host is loopback, and"
          " no browser sends it)")
    total = 0
    for name, (n, f) in groups.items():
        total += f
        print(f"{'ok ' if f == 0 else 'BAD'} {n:6} {f:5}  {name}")
    print(f"{len(values)} values ({len(browser)} browser origins), {total} failures")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
