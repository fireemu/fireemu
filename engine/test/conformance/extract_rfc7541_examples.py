#!/usr/bin/env python3
"""Extracts the header block examples of RFC 7541 Appendix C (C.2 to C.6) into hpack-cases/rfc7541-appendix-c.json.

Usage: python3 -I test/conformance/extract_rfc7541_examples.py rfc7541.txt (from https://www.rfc-editor.org/rfc/rfc7541.txt)
Each example group shares one decoding context: C.2.1 to C.2.4 are independent, C.3 to C.6 hold three blocks each,
and C.5 and C.6 use a 256-byte table. The output has the shape of an hpack-test-case story list.
"""
import json
import os
import re
import sys

GROUPS = [("C.2.1", ["C.2.1"], 4096), ("C.2.2", ["C.2.2"], 4096), ("C.2.3", ["C.2.3"], 4096), ("C.2.4", ["C.2.4"], 4096),
          ("C.3", ["C.3.1", "C.3.2", "C.3.3"], 4096), ("C.4", ["C.4.1", "C.4.2", "C.4.3"], 4096),
          ("C.5", ["C.5.1", "C.5.2", "C.5.3"], 256), ("C.6", ["C.6.1", "C.6.2", "C.6.3"], 256)]
PAGE_BREAK = re.compile(r"^(Peon & Ruellan .*\[Page \d+\]|RFC 7541 .*May 2015|\f)$")


def sections(lines):
    out, name = {}, None
    for line in lines:
        m = re.match(r"^(C\.\d+\.\d+)\.\s", line)
        if m:
            name = m.group(1)
            out[name] = []
        elif re.match(r"^C\.\d+\.\s", line) or line.startswith("Appendix") or line.startswith("Authors' Addresses"):
            name = None
        elif name:
            out[name].append(line)
    return out


def block_of(body):
    text = [l for l in body if not PAGE_BREAK.match(l.strip())]
    i = next(i for i, l in enumerate(text) if l.strip() == "Hex dump of encoded data:")
    hexes = []
    for l in text[i + 1:]:
        if not l.strip():
            if hexes:
                break
            continue
        hexes.append(l.split("|")[0].replace(" ", ""))
    j = next(i for i, l in enumerate(text) if l.strip() == "Decoded header list:")
    headers = []
    for l in text[j + 1:]:
        if not l.strip():
            if headers:
                break
            continue
        if not l.startswith("   ") or l.startswith("    "):
            break
        name, value = re.match(r"^(:?[^:]+): (.*)$", l.strip()).groups()
        headers.append({name: value})
    return "".join(hexes), headers


def main():
    with open(sys.argv[1], encoding="ascii") as f:
        secs = sections(f.read().splitlines())
    stories = []
    for group, names, table in GROUPS:
        cases = []
        for seqno, name in enumerate(names):
            wire, headers = block_of(secs[name])
            cases.append({"seqno": seqno, "wire": wire, "headers": headers})
        stories.append({"description": f"RFC 7541 Appendix {group}", "table_size": table, "cases": cases})
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hpack-cases", "rfc7541-appendix-c.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(stories, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
