"""Compare the effective schedule retry options in the public Functions inventory."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_schedule_zone import schedules


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-schedule-retry-display.tsv"
SCHEDULE = "every 5 minutes"
DEFAULTS = {"retryCount": 0, "maxRetrySeconds": 0, "minBackoffSeconds": 5,
            "maxBackoffSeconds": 3600, "maxDoublings": 5}
CASES = {
    "defaults": {},
    "custom": dict(zip(DEFAULTS, (5, 120, 4, 45, 3))),
    "zeros": dict.fromkeys(DEFAULTS, 0),
    "partial": {"maxRetrySeconds": 30},
    "fractions": dict(zip(DEFAULTS, (2, 20.5, 1.125, 15.999999999, 1))),
    "negative": dict.fromkeys(DEFAULTS, -1),
    "overflow": dict.fromkeys(DEFAULTS, 1e24),
    "nonnumeric": dict(zip(DEFAULTS, ("5", None, True, {}, []))),
    "large": dict(zip(DEFAULTS, (2**32 - 1, 2**63 - 1024, 2**32, 2**48, 2**32))),
}


def fixture(root, profile, manifest, sdk, rows):
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"schedule-retries","main":"index.cjs"}')
    functions = {"source": "."}
    script = ['const v1 = require("firebase-functions/v1");',
              'const {onSchedule} = require("firebase-functions/v2/scheduler");']
    if not manifest and profile == "emulator":
        # Invalid Gen1 duration declarations must be isolated from valid exports.
        for index, duration in enumerate(["01s", "2ss", ["3s"]]):
            config = json.dumps({"maxRetryDuration": duration})
            script.append(f'exports.bad{index} = v1.pubsub.schedule("{SCHEDULE}").retryConfig({config}).onRun(() => {{}});')
    definitions = []
    expected = {}
    for row in rows:
        source, case = row["Source"], row["Options"]
        name = source + case
        options = CASES[case]
        expected[name] = DEFAULTS.copy()
        for key, value in options.items():
            if type(value) in (int, float):
                limit = 2**(64 if key.endswith("Seconds") else 32) - 1
                expected[name][key] = max(0, min(int(value), limit))
        if source == "manifest":
            trigger = {"type": "schedule", "schedule": SCHEDULE, "timeZone": "UTC"}
            if options:
                trigger["retryConfig"] = options
            definitions.append({"name": name, "generation": 2, "trigger": trigger})
        elif source == "v1":
            config = {k.replace("Seconds", "Duration"): f"{v}s" if k.endswith("Seconds") else v
                      for k, v in options.items()}
            retry = f".retryConfig({json.dumps(config)})" if config else ""
            script.append(f'exports.{name} = v1.pubsub.schedule("{SCHEDULE}").timeZone("UTC"){retry}.onRun(() => {{}});')
        else:
            config = json.dumps({"schedule": SCHEDULE, "timeZone": "UTC", **options})
            script.append(f"exports.{name} = onSchedule({config}, () => {{}});")
    if manifest:
        functions["manifest"] = "manifest.json"
        (root / "manifest.json").write_text(json.dumps({"functions": definitions}))
    (root / "index.cjs").write_text("\n".join(script))
    (root / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "functions": functions,
    }))
    return expected


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("emulator", "strict"):
        for manifest in (False, True):
            rows = [r for r in table if r["Profile"] == profile and (r["Source"] == "manifest") == manifest]
            with tempfile.TemporaryDirectory(prefix="femu-schedule-retries-") as directory:
                root = Path(directory)
                expected = fixture(root, profile, manifest, sdk, rows)
                rust = schedules(reference, True, root)
                actual = schedules(native, False, root)
                if not manifest and profile == "emulator":
                    for implementation in ("rust", "native"):
                        log = (root / implementation / "daemon.log").read_text()
                        assert log.count("maxRetryDuration did not resolve to a seconds duration") == 3, log
                assert actual.keys() == rust.keys() == expected.keys(), (profile, actual.keys(), rust.keys(), expected.keys())
                for name, retry in expected.items():
                    assert rust[name]["retryConfig"] == retry, (name, retry, rust[name])
                    assert actual[name] == rust[name], (profile, name, actual[name], rust[name])
    print(f"Schedule retry inventory matched for {len(table)} cases")


if __name__ == "__main__":
    main()
