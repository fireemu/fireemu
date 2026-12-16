#!/usr/bin/env python3
"""Checks an Autobahn TestSuite index.json report against ws_autobahn_known_differences.json.

Fails on any unpinned FAILED/UNIMPLEMENTED/NON-STRICT case, any stale pin, any missing reason,
or any change in total/informational case counts.

usage: check_ws_autobahn.py INDEX_JSON KNOWN_JSON
"""
from __future__ import annotations

import json
import sys


def case_key(case_id: str) -> list[int]:
    return [int(part) for part in case_id.split(".")]


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_ws_autobahn.py INDEX_JSON KNOWN_JSON", file=sys.stderr)
        return 2
    with open(sys.argv[1], encoding="utf-8") as f:
        report = json.load(f)
    with open(sys.argv[2], encoding="utf-8") as f:
        known = json.load(f)

    if len(report) != 1:
        print(f"FAIL: expected 1 agent in Autobahn report, got {len(report)}")
        return 1
    agent = next(iter(report.values()))

    ok_cases = set()
    non_strict = set()
    informational = set()
    failed = set()
    for cid, entry in agent.items():
        b = entry.get("behavior")
        bc = entry.get("behaviorClose")
        if b == "OK" and bc in ("OK", None):
            ok_cases.add(cid)
        elif b == "INFORMATIONAL" and bc in ("OK", "INFORMATIONAL", None):
            informational.add(cid)
        elif b == "NON-STRICT" and bc in ("OK", None):
            non_strict.add(cid)
        else:
            failed.add(cid)

    problems = 0
    expected_total = known["expected_total"]
    if len(agent) != expected_total:
        print(f"FAIL: expected {expected_total} Autobahn cases, got {len(agent)}")
        problems += 1

    expected_info = set(known["expected_informational"])
    if informational != expected_info:
        print(
            f"FAIL: informational cases changed: got {sorted(informational, key=case_key)}, "
            f"expected {sorted(expected_info, key=case_key)}"
        )
        problems += 1

    pinned_ns = known["non_strict"]
    for cid in sorted(non_strict - set(pinned_ns), key=case_key):
        print(f"FAIL (unpinned NON-STRICT): {cid}")
        problems += 1
    for cid in sorted(set(pinned_ns) - non_strict, key=case_key):
        print(f"STALE NON-STRICT pin (passes now; remove from {sys.argv[2]}): {cid}")
        problems += 1
    for cid, why in sorted(pinned_ns.items(), key=lambda kv: case_key(kv[0])):
        if not str(why).strip():
            print(f"FAIL (NON-STRICT pinned without reason): {cid}")
            problems += 1

    pinned_fail = known["failed"]
    for cid in sorted(failed - set(pinned_fail), key=case_key):
        print(f"FAIL (unpinned {agent[cid].get('behavior')}/{agent[cid].get('behaviorClose')}): {cid}")
        problems += 1
    for cid in sorted(set(pinned_fail) - failed, key=case_key):
        print(f"STALE FAILED pin (passes now; remove from {sys.argv[2]}): {cid}")
        problems += 1
    for cid, why in sorted(pinned_fail.items(), key=lambda kv: case_key(kv[0])):
        if not str(why).strip():
            print(f"FAIL (FAILED pinned without reason): {cid}")
            problems += 1

    pinned_count = len(non_strict & set(pinned_ns)) + len(failed & set(pinned_fail))
    print(
        f"ws-autobahn: {len(agent)} cases, {len(ok_cases)} OK, {len(non_strict)} NON-STRICT "
        f"({len(non_strict & set(pinned_ns))} pinned), {len(informational)} INFORMATIONAL, "
        f"{len(failed)} FAILED ({pinned_count} total pinned), {problems} problems"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
