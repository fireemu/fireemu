"""Compare schedule time zones in the Functions inventory with the Rust daemon."""

import csv
import json
from pathlib import Path
import sys
import tempfile

from functions_admin_list import inventory


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/functions-schedule-zone.tsv"
ZONES = {"implicit": None, "absent": None, "utc": "UTC", "named": "Asia/Tokyo"}
FIXTURE = """
const {onSchedule} = require("firebase-functions/v2/scheduler");
exports.v2implicit = onSchedule("every 5 minutes", () => {});
exports.v2absent = onSchedule({schedule: "every 5 minutes"}, () => {});
exports.v2utc = onSchedule({schedule: "every 5 minutes", timeZone: "UTC"}, () => {});
exports.v2named = onSchedule({schedule: "every 5 minutes", timeZone: "Asia/Tokyo"}, () => {});
const v1 = require("firebase-functions/v1");
exports.v1implicit = v1.pubsub.schedule("every 5 minutes").onRun(context => {});
exports.v1absent = v1.runWith({preserveExternalChanges: true}).pubsub.schedule("every 5 minutes").onRun(context => {});
exports.v1utc = v1.pubsub.schedule("every 5 minutes").timeZone("UTC").onRun(context => {});
exports.v1named = v1.pubsub.schedule("every 5 minutes").timeZone("Asia/Tokyo").onRun(context => {});
"""


def schedules(binary, reference, root):
    scratch = root / ("rust" if reference else "native")
    scratch.mkdir()
    (status, body), = inventory(binary, root, scratch, reference, enqueue=False)
    assert status == 200, body
    return {entry["name"]: entry["trigger"] for entry in body["functions"]}


def compare(root, profile, source, rows, native, reference, sdk, configured=None):
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"schedule-zone","main":"index.cjs"}')
    (root / "index.cjs").write_text(FIXTURE)
    functions = {"source": "."}
    expected = {}
    definitions = []
    for row in rows:
        generation, zone = row["Generation"], row["Zone"]
        name = generation + zone
        trigger = {"type": "schedule", "schedule": "every 5 minutes"}
        if zone != "absent":
            trigger["timeZone"] = ZONES[zone]
        definition = {"name": name, "trigger": trigger}
        if generation == "v2" or zone != "absent":
            definition["generation"] = 1 if generation == "v1" else 2
        definitions.append(definition)
        default = "America/Los_Angeles" if generation == "v1" and profile == "strict" else None
        expected[name] = ZONES[zone] or configured or default
    if source == "manifest":
        functions["manifest"] = "manifest.json"
        (root / "manifest.json").write_text(json.dumps({"functions": definitions}))
    (root / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": profile, "functions": functions,
        **({"scheduler": {"defaultTimeZone": configured}} if configured else {}),
    }))
    rust = schedules(reference, True, root)
    actual = schedules(native, False, root)
    assert actual.keys() == rust.keys() == expected.keys(), (actual, rust)
    for name, zone in expected.items():
        assert actual[name]["kind"] == rust[name]["kind"] == "schedule"
        assert actual[name]["schedule"] == rust[name]["schedule"] == "every 5 minutes"
        assert actual[name]["timeZone"] == rust[name]["timeZone"] == zone, (profile, source, name, actual[name], rust[name])


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("strict", "emulator"):
        for source in ("sdk", "manifest"):
            rows = [r for r in table if r["Profile"] == profile and r["Source"] == source]
            with tempfile.TemporaryDirectory(prefix="femu-schedule-zone-") as directory:
                compare(Path(directory), profile, source, rows, native, reference, sdk)
    print(f"Schedule zones matched for {len(table)} cases")


if __name__ == "__main__":
    main()
