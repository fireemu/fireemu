"""Compare strict schedule job admission and the priority of retry diagnostics."""
import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_schedule_zone import schedules

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-schedule-limits.tsv"
PREFIX = 'manifest: function "{name}": Cloud Scheduler refuses this schedule\'s job (HTTP 400 INVALID_ARGUMENT): '


def check(binary, reference, root, name, jobs):
    try:
        loaded = schedules(binary, reference, root)
    except AssertionError:
        log = (root / ("rust" if reference else "native") / "daemon.log").read_text()
        prefix = PREFIX.format(name=name)
        assert prefix in log, (binary, log)
        return log.split(prefix, 1)[1].splitlines()[0]
    assert set(loaded) == jobs
    return None


def compare(native, rust, sdk, root, row):
    minimum, maximum = {"inverted": (2, 0), "equal": (5, 5), "valid": (1, 60)}[row["Range"]]
    options = dict(retryCount=int(row["Count"]), maxRetrySeconds=1.5 if row["Seconds"] == "fraction" else 1,
                   minBackoffSeconds=minimum, maxBackoffSeconds=maximum)
    jobs = {"job": options}
    manifest = jobs if row["Source"] == "manifest" else None
    return compare_jobs(native, rust, sdk, root, jobs, manifest, "job", row["Profile"], int(row["Generation"]))


def compare_jobs(native, rust, sdk, root, jobs, manifest, refused, profile="strict", generation=2):
    functions = {"source": "."}
    common = {"schedule": "every 5 minutes", "timeZone": "UTC"}
    if manifest is not None:
        functions["manifest"] = "manifest.json"
        definitions = [{"name": name, "generation": generation, "trigger": dict(common, type="schedule", retryConfig=options)}
                       for name, options in manifest.items()]
        (root / "manifest.json").write_text(json.dumps({"functions": definitions}))
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"limits","main":"index.cjs"}')
    exports = [f'exports.{name} = onSchedule({json.dumps(dict(common, **options))}, () => {{}});'
               for name, options in jobs.items()]
    (root / "index.cjs").write_text('const {onSchedule} = require("firebase-functions/v2/scheduler");\n' + "\n".join(exports))
    (root / "settings.json").write_text(json.dumps({"schemaVersion": 1, "profile": profile, "functions": functions}))
    expected = check(rust, True, root, refused, set(jobs))
    actual = check(native, False, root, refused, set(jobs))
    return expected, actual


def check_precedence(native, rust, sdk):
    name = "backoff" + "x" * 53
    valid = {"first": {}, name: {}, "last": {}}
    invalid = {"first": {}, name: {"minBackoffSeconds": 2, "maxBackoffSeconds": 1}, "last": {"retryCount": 6}}
    for jobs, manifest in [(invalid, valid), (valid, invalid), (invalid, None)]:
        with tempfile.TemporaryDirectory() as folder:
            expected, actual = compare_jobs(native, rust, sdk, Path(folder), jobs, manifest, name)
            assert (expected is None) == (manifest is valid), expected
            assert expected == actual, (expected, actual)


def main(native, rust, sdk):
    check_precedence(native, rust, sdk)
    with TABLE.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for row in rows:
        with tempfile.TemporaryDirectory() as folder:
            expected, actual = compare(native, rust, sdk, Path(folder), row)
            if expected != actual:
                differences.append((row, expected, actual))
    assert not differences, (len(differences), differences[:2])
    print(len(rows), "scheduler retry decisions and 3 precedence cases match")


if __name__ == "__main__":
    main(*(Path(arg).resolve() for arg in sys.argv[1:]))
