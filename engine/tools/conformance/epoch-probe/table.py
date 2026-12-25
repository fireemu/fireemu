"""Tabulates probe results; with two directories, prints the rows where they differ.
usage: table.py <dir> [<other dir>]"""
import json
import sys


def load(d):
    rows = {}
    for cfg in ["strict-signed", "strict-unsigned", "emulator-signed", "emulator-unsigned"]:
        try:
            with open(f"{d}/{cfg}.jsonl", encoding="utf-8") as f:
                for line in f:
                    r = json.loads(line)
                    rows[(cfg, r["scenario"])] = r
        except FileNotFoundError:
            pass
    return rows


def brief(r):
    if r is None:
        return "-"
    if "error" in r or "exception" in r:
        return "ERR " + str(r.get("error") or r.get("exception"))[:60]
    a = r.get("after", {})
    if "after_untenanted" in r:
        u = r["after_untenanted"]
        return (f"before={r['before']['lookup']}/{r['before']['firestore']}/{r['before']['storage']} "
                f"after={a.get('lookup')}/{a.get('firestore')}/{a.get('storage')} "
                f"untenanted={u.get('lookup')}/{u.get('firestore')}/{u.get('storage')}")
    tb = r.get("token_before", {})
    ta = r.get("token_after", {})
    fr = r.get("fresh", {})
    return (f"before={r['before']['lookup']}/{r['before']['firestore']}/{r['before']['storage']} "
            f"after={a.get('lookup')}/{a.get('firestore')}/{a.get('storage')} "
            f"epoch={tb.get('epoch_claim')} kid_same={r.get('kid_same')} "
            f"fresh={fr.get('lookup')}/{fr.get('firestore')}/{fr.get('storage')}" if fr else
            f"before={r['before']['lookup']}/{r['before']['firestore']}/{r['before']['storage']} "
            f"after={a.get('lookup')}/{a.get('firestore')}/{a.get('storage')} "
            f"epoch={tb.get('epoch_claim')} kid_same={r.get('kid_same')} after_tok={ta}")


a = load(sys.argv[1])
b = load(sys.argv[2]) if len(sys.argv) > 2 else None
diffs = 0
for key in sorted(a):
    if b is None:
        print(f"{key[0]:18} {key[1]:32} {brief(a[key])}")
    else:
        x, y = brief(a[key]), brief(b.get(key))
        if x != y:
            diffs += 1
            print(f"{key[0]:18} {key[1]:32}\n   ref: {x}\n   c:   {y}")
if b is not None:
    print(f"rows {len(a)} differing {diffs}")
