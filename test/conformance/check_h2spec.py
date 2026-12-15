#!/usr/bin/env python3
"""Checks an h2spec JUnit report against the pinned list of cases the server is known to fail, each with the reason.

A case that fails and is not pinned is a failure; so is a pinned case that now passes (re-pin by removing it).
Require the complete v2.6.0 report. The h2c REST response body enables all flow-control cases.

usage: check_h2spec.py JUNIT_XML KNOWN_FAILURES_JSON
"""
import json
import sys
import xml.etree.ElementTree as ET


def main():
    report, known_path = sys.argv[1], sys.argv[2]
    with open(known_path, encoding="utf-8") as f:
        known = json.load(f)
    root = ET.parse(report).getroot()
    failed, skipped, total = set(), [], 0
    for case in root.iter("testcase"):
        total += 1
        key = f"{case.get('package')} | {case.get('classname')}"
        if case.find("error") is not None or case.find("failure") is not None:
            failed.add(key)
        elif case.find("skipped") is not None:
            skipped.append(key)
    problems = 0
    if total != 147:
        print(f"FAIL: expected 147 h2spec cases, got {total}")
        problems += 1
    if skipped:
        print(f"FAIL: expected no skips, got {len(skipped)}")
        problems += 1
    for key in sorted(failed - set(known)):
        print(f"FAIL (not pinned): {key}")
        problems += 1
    for key in sorted(set(known) - failed):
        print(f"STALE (passes now; remove it from {known_path}): {key}")
        problems += 1
    for key, why in sorted(known.items()):
        if not why.strip():
            print(f"FAIL (pinned without a reason): {key}")
            problems += 1
    for key in skipped:
        print(f"skipped: {key}")
    print(f"h2spec: {total} cases, {len(failed)} failing ({len(failed & set(known))} pinned), "
          f"{len(skipped)} skipped, {problems} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
