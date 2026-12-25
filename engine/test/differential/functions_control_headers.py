"""Compare Functions diagnostics when no runtime is configured, including named sessions."""

import csv
from pathlib import Path
import sys

from control_browser_refusal import daemon


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-control-headers.tsv"
TAIL = {"history": "/history", "logs": "/logs", "status": "", "trailing": "/history/",
        "other": "/other", "nested": "/more/functions/logs"}
CLIENT = {"direct": ("absent", "missing"), "page": ("origin", "missing"), "permitted": ("origin", "valid")}


def observe(binary, reference, cases):
    replies = []
    with daemon(binary, reference) as request:
        for case in cases:
            target = f"/v1/sessions/{case['Session']}/functions" + TAIL[case["Route"]]
            if case["Query"] == "added":
                target += "?fixture=/functions/history"
            browser, credential = CLIENT[case["Client"]]
            replies.append(request(target, method=case["Method"], browser=browser, credential=credential))
    return replies


def main(native, reference):
    with TABLE.open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    expected = observe(reference, True, cases)
    actual = observe(native, False, cases)
    failures = []
    for row, rust, local in zip(cases, expected, actual):
        diagnostic = row["Route"] in ("logs", "history", "nested")
        assert rust[1] == ("no-store" if diagnostic else None), (row, rust)
        if rust != local:
            failures.append((row, rust, local))
    for failure in failures:
        print(failure)
    assert len(expected) == len(actual) == len(cases)
    assert not failures, f"{len(failures)} Functions control header or body mismatches"
    print(f"{len(cases)} Functions diagnostics and session responses match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
