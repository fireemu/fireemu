#!/usr/bin/env python3
"""Path-level diff of two probe outputs: cmp2.py ref.json c.json [ignore-path-substrings...]"""
import json
import re
import sys

VOLATILE = {"idToken", "refreshToken", "localId", "sessionInfo", "expiresIn", "oobCode", "oobLink",
            "passwordPolicyLastUpdateTime", "lastUpdateTime"}


def flat(v, p="", out=None):
    if out is None:
        out = {}
    if isinstance(v, dict):
        if not v:
            out[p] = "{}"
        for k, x in v.items():
            flat(x, f"{p}.{k}", out)
    elif isinstance(v, list):
        if not v:
            out[p] = "[]"
        for i, x in enumerate(v):
            flat(x, f"{p}[{i}]", out)
    else:
        k = p.rsplit(".", 1)[-1]
        if k in VOLATILE:
            v = "<v>"
        if isinstance(v, str):
            v = re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z", "<time>", v)
            v = re.sub(r"127\.0\.0\.1:\d+", "<host>", v)
        out[p] = v
    return out


a = json.load(open(sys.argv[1]))
b = json.load(open(sys.argv[2]))
ign = sys.argv[3:]
same = 0
for x, y in zip(a, b):
    fx, fy = flat(x["body"]), flat(y["body"])
    keys = sorted(set(fx) | set(fy))
    d = [k for k in keys if fx.get(k, "<absent>") != fy.get(k, "<absent>") and not any(s in k for s in ign)]
    if x["status"] == y["status"] and not d:
        same += 1
        continue
    print(f"== {x['i']} {x['id']} ref={x['status']} c={y['status']}")
    for k in d[:12]:
        print(f"   {k}: ref={json.dumps(fx.get(k, '<absent>'), ensure_ascii=False)[:200]} c={json.dumps(fy.get(k, '<absent>'), ensure_ascii=False)[:200]}")
    if len(d) > 12:
        print(f"   ... {len(d) - 12} more")
print(f"same {same}/{len(a)}")
