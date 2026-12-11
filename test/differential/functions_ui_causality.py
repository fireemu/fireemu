"""Compare Functions causality across ordinary schedule execution and reset."""

import csv
from collections import defaultdict
from pathlib import Path
import sys
import tempfile

from functions_ui_status import PHASES, sample


def inspect(binary, reference, root, profile, modules, *, restore):
    observed = {}
    for phase, status in zip(PHASES, sample(binary, reference, root, profile, modules, restore=restore)):
        causal = status.get("causality")
        assert causal is not None, (binary, phase, status)
        assert causal["retention"] == 512 and causal["evicted"] == 0 and not causal["truncated"]
        assert causal["retained"] == len(causal["events"])
        for entry in causal["events"]:
            # The diagnostics use each runtime's own monotonically assigned event IDs.
            assert entry["eventId"].isdigit()
            del entry["eventId"]
        observed[phase] = causal
    assert not observed["empty"]["events"]
    running = observed["event-running"]["events"]
    assert len(running) == 1 and not running[0]["terminal"]
    assert [p["phase"] for p in running[0]["phases"]] == ["registered", "running"]
    complete = observed["event-completed"]
    assert len(complete["events"]) == 1
    entry = complete["events"][0]
    assert entry["terminal"] and entry["source"] == "scheduler" and entry["function"] == "minuteMark"
    assert [p["phase"] for p in entry["phases"]] == ["registered", "running", "completed"]
    assert not observed["reset"]["events"] and observed["reset"]["resetGaps"] == 1
    return observed


def main():
    native, rust, modules = (Path(arg).resolve() for arg in sys.argv[1:])
    matrix = Path(__file__).resolve().parents[2] / "verification/pict/functions-ui-causality.tsv"
    cases = defaultdict(list)
    with matrix.open(newline="") as fixture:
        for row in csv.DictReader(fixture, delimiter="\t"):
            cases[row["Profile"], row["Clear"]].append(row["Transition"])
    for (profile, clear), phases in cases.items():
        with tempfile.TemporaryDirectory(prefix="femu-causality-") as scratch:
            root = Path(scratch)
            expected = inspect(rust, True, root / "rust", profile, modules, restore=clear == "restore")
            actual = inspect(native, False, root / "c", profile, modules, restore=clear == "restore")
            for phase in phases:
                assert actual[phase] == expected[phase], (profile, clear, phase, actual[phase], expected[phase])
            assert actual == expected, (profile, clear, actual, expected)
            print(f"{profile}/{clear}: {len(actual)} causality observations agree")


if __name__ == "__main__":
    main()
