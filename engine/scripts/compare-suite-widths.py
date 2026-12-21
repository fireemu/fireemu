#!/usr/bin/env python3
"""Compare suite concurrency using the same prebuilt executables."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import subprocess
import time


def fingerprint(files):
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}


def measure(command, env, log):
    cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    with log.open("wb") as output:
        status = subprocess.run(command, env=env, stdout=output, stderr=subprocess.STDOUT).returncode
    elapsed = time.monotonic() - started
    final = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {"exit": status, "wall_seconds": elapsed, "user_seconds": final.ru_utime - cpu.ru_utime,
            "system_seconds": final.ru_stime - cpu.ru_stime, "load_at_end": os.getloadavg()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-runner", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--expected-groups", type=int, default=80)
    args = parser.parse_args()
    output = args.output.resolve()
    reference = args.reference_runner.read_text()
    os.chdir(Path(__file__).resolve().parent.parent)
    groups = sorted(Path("test/suites").glob("*.suite"))
    if len(groups) != args.expected_groups or args.rounds < 1:
        parser.error("provide a positive round count and the exact group count")
    files = [Path("build") / name for name in ("test_main", "test_main_asan", "femu_cli")]
    files += groups + [Path("scripts/run-suites.sh"), Path("scripts/run-suites.py"), Path("scripts/check-test-suites.sh")]
    initial = fingerprint(files)
    output.mkdir()
    (output / "inputs.json").write_text(json.dumps({
        "fingerprints": initial, "reference_sha256": hashlib.sha256(reference.encode()).hexdigest(),
        "groups": len(groups), "platform": platform.platform(), "cpu_count": os.cpu_count(),
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    }, indent=2) + "\n")
    mac_leaks = platform.system() == "Darwin" and shutil.which("leaks")
    for mode in ("normal", "asan", "leaks"):
        leak_tool = bool(mode == "leaks" and mac_leaks)
        binary = "./build/test_main" if mode == "normal" or leak_tool else "./build/test_main_asan"
        suite_args = [binary, "--leaks"] if leak_tool else [binary]
        env = {**os.environ, "FEMU_SUITES_RECHECK": "0"}
        if binary.endswith("_asan"):
            detect = 1 if mode == "leaks" else 0
            env.update(ASAN_OPTIONS=f"detect_leaks={detect}:abort_on_error=1", UBSAN_OPTIONS="print_stacktrace=1")
        for step in range(args.rounds):
            widths = ["legacy", "4", "8", "12", str(len(groups))]
            if step % 2:
                widths.reverse()
            for width in widths:
                env["FEMU_SUITES_JOBS"] = "0" if width == "legacy" else width
                selector = ["sh", "-c", reference, "scripts/run-suites.sh"] if width == "legacy" else ["sh", "scripts/run-suites.sh"]
                log = output / f"{mode}-{width}-{step + 1}.log"
                load_before = os.getloadavg()
                result = measure(selector + suite_args, env, log)
                went_green = re.search(rf"^run-suites: all {len(groups)} groups passed .*", log.read_text(errors="replace"), re.M)
                result.update(mode=mode, width=width, round=step + 1, load_before=load_before,
                              full_manifest_passed=bool(went_green and result["exit"] == 0))
                with (output / "results.jsonl").open("a") as report:
                    report.write(json.dumps(result) + "\n")
                print(json.dumps(result), flush=True)
                if fingerprint(files) != initial:
                    raise SystemExit("suite inputs changed during comparison")
                if not result["full_manifest_passed"]:
                    raise SystemExit(f"suite verdict failed; inspect {log}")


if __name__ == "__main__":
    main()
