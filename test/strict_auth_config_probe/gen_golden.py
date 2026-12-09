#!/usr/bin/env python3
"""Emit the C table of the reference's configuration answers:
gen_golden.py <requests.json> <out-ref-PROF.json> <PROF> [<table name>, default PROF].

Each row: method, path, query, body, whether the owner credential is sent, the reference status, and the SHA-256 of
the reference body in canonical form (members sorted, compact, RFC 3339 instants replaced by "<time>",
`client.apiKey` removed because the C build declares no API keys).
"""
import hashlib
import json
import re
import sys

reqs = json.load(open(sys.argv[1]))
outs = json.load(open(sys.argv[2]))
prof = sys.argv[3]
TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")
# The emulator profile keeps a store per project, which the C build does not model (it refuses another project).
SKIP = {"get-bad-origin"} | ({"get-other", "patch-other", "emu-get-other"} if prof == "emulator" else set())


def keep(r):
    p = r["p"]
    if r["id"] in SKIP or r.get("h"):
        return False
    return ("/config" in p or p.endswith("/v1/projects") or "passwordPolicy" in p or "recaptcha" in p
            or r["id"] == "wipe" or r["id"].startswith("edge-oob-"))


def canon(v):
    if isinstance(v, dict):
        out = {k: canon(x) for k, x in v.items()}
        if isinstance(out.get("client"), dict):
            out["client"].pop("apiKey", None)
        return out
    if isinstance(v, list):
        return [canon(x) for x in v]
    if isinstance(v, str) and TIME.match(v):
        return "<time>"
    return v


def c_str(s):
    if s is None:
        return "NULL"
    out = []
    for ch in s:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "?":
            out.append("\\?")
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        else:
            for b in ch.encode("utf-8"):
                out.append("\\%03o" % b)
    return '"' + "".join(out) + '"'


rows = []
for r, o in zip(reqs, outs):
    if not keep(r):
        continue
    body = o["body"]
    text = json.dumps(canon(body), sort_keys=True, separators=(",", ":"), ensure_ascii=False) if not isinstance(body, str) else body
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    path = r["p"].replace("{p}", "p1")
    b = r.get("b")
    if b is not None:
        b = b.replace("{p}", "p1")
    rows.append("    {%s, %s, %s, %s, %s, %dU, \"%s\"}, /* %s */" % (
        c_str(r["m"]), c_str(path), c_str(r.get("q", "")), c_str(b if b is not None else ""),
        "true" if r.get("admin", True) else "false", o["status"], digest, r["id"]))
print("static const sac_golden_t kSacGolden_%s[] = {" % (sys.argv[4] if len(sys.argv) > 4 else prof))
print("\n".join(rows))
print("};")
