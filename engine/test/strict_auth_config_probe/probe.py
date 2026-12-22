#!/usr/bin/env python3
"""Send a fixed list of requests to the Auth emulator and record status and body.

usage: probe.py <requests.json> <out.json> <project>
Each request: {"m": method, "p": path, "q": query, "b": raw body text, "h": {header: value}, "admin": bool}.
"{p}" in path/body is replaced by the project id.
"""
import json
import os
import sys
import http.client

reqs = json.load(open(sys.argv[1]))
out_path = sys.argv[2]
project = sys.argv[3]
host = os.environ["FIREBASE_AUTH_EMULATOR_HOST"]
h, port = host.rsplit(":", 1)
results = []
for i, r in enumerate(reqs):
    path = r["p"].replace("{p}", project)
    q = r.get("q", "")
    if q:
        path += "?" + q
    body = r.get("b")
    if body is not None:
        body = body.replace("{p}", project)
        for prev in results:
            if isinstance(prev["body"], dict):
                for k, v in prev["body"].items():
                    if isinstance(v, str):
                        body = body.replace("{ref:%s:%s}" % (prev["id"], k), v)
        body = body.encode()
    headers = dict(r.get("h", {}))
    if r.get("admin", True):
        headers.setdefault("Authorization", "Bearer owner")
    if body is not None:
        headers.setdefault("Content-Type", "application/json")
    c = http.client.HTTPConnection(h, int(port), timeout=30)
    try:
        c.request(r["m"], path, body=body, headers=headers)
        resp = c.getresponse()
        data = resp.read().decode("utf-8", "replace")
        status = resp.status
    except Exception as e:  # noqa: BLE001
        status, data = -1, repr(e)
    finally:
        c.close()
    try:
        parsed = json.loads(data)
    except Exception:  # noqa: BLE001
        parsed = data
    results.append({"i": i, "id": r.get("id", ""), "status": status, "body": parsed, "raw": data})
json.dump(results, open(out_path, "w"), indent=1, sort_keys=True, ensure_ascii=False)
