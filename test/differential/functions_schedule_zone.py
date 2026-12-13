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


SDK_FIXTURE = """
const {onSchedule} = require("firebase-functions/v2/scheduler");
exports.emptyZone = onSchedule({schedule: "every 5 minutes", timeZone: ""}, () => {});
for (const [name, scheduleTrigger] of [["badRecord", []], ["asyncRecord", Promise.resolve({})]]) {
  exports[name] = Object.assign(() => {}, {__endpoint: {platform: "gcfv2", scheduleTrigger}});
}
function boundary(name, platform, record, zone) {
  const timeZone = zone === "undefined" ? undefined : {
    value: () => ({[Symbol.for("firebase-functions:ResetValue:Tag")]: true}),
  };
  const valid = {schedule: "every 5 minutes", timeZone};
  const scheduleTrigger = {valid, null: null, false: false, empty: "", zero: 0}[record];
  const eventTrigger = {eventType: "google.pubsub.topic.publish", resource: "projects/demo-app/topics/foo"};
  const metadata = platform === "legacy"
    ? {__trigger: {schedule: scheduleTrigger, eventTrigger}}
    : {__endpoint: {platform, scheduleTrigger}};
  exports[name] = Object.assign(() => {}, metadata);
}
function define(name, platform, field, kind) {
  const trigger = {schedule: "every 5 minutes", timeZone: "Asia/Tokyo"};
  const original = trigger[field];
  let reads = 0;
  const values = {
    valid: original,
    null: null,
    reset: {[Symbol.for("firebase-functions:ResetValue:Tag")]: true},
    empty: "",
    number: 42,
    expression: {get value() {
      if (++reads !== 1) throw Error("read twice");
      return () => original;
    }},
    unresolved: {value: () => undefined},
    async: {value: () => Promise.resolve(original)},
    cel: "{{ params.VALUE }}",
  };
  if (kind === "absent") delete trigger[field];
  else trigger[field] = values[kind];
  exports[name] = Object.assign(() => {}, {__endpoint: {platform, scheduleTrigger: trigger}});
}
"""


def compare_sdk(root, native, reference, sdk):
    (root / "node_modules").symlink_to(sdk, target_is_directory=True)
    (root / "package.json").write_text('{"name":"schedule-sdk","main":"index.cjs"}')
    (root / "settings.json").write_text(json.dumps({
        "schemaVersion": 1, "profile": "emulator", "functions": {"source": "."},
    }))
    source = [SDK_FIXTURE]
    expected = set()
    rejected = {"emptyZone", "badRecord", "asyncRecord"}
    with TABLE.with_name("functions-schedule-sdk.tsv").open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            generation, field, value = row["Generation"], row["Field"], row["Value"]
            name = generation + field + value
            source.append(f'define("{name}", "gcf{generation}", "{field}", "{value}");')
            optional = field == "timeZone" and value in ("absent", "null", "reset")
            (expected if optional or value in ("valid", "expression") else rejected).add(name)
    with TABLE.with_name("functions-schedule-boundaries.tsv").open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            platform, record, zone = row["Platform"], row["Record"], row["Zone"]
            name = platform + record + zone
            source.append(f'boundary("{name}", "{platform}", "{record}", "{zone}");')
            scheduled = platform != "unknown" and record == "valid" and zone == "undefined"
            pubsub = platform == "legacy" and record != "valid"
            (expected if scheduled or pubsub else rejected).add(name)
    (root / "index.cjs").write_text("\n".join(source))

    def snapshot(binary, rust):
        scratch = root / ("rust" if rust else "native")
        scratch.mkdir()
        (status, body), = inventory(binary, root, scratch, rust, enqueue=False)
        assert status == 200, body
        served = {entry["name"]: entry["trigger"] for entry in body["functions"]}
        ignored = {entry["name"]: entry for entry in body["status"]["ignored"]}
        assert served.keys() == expected, served
        assert ignored.keys() == rejected, ignored
        return served, ignored

    rust = snapshot(reference, True)
    actual = snapshot(native, False)
    assert actual == rust, (actual, rust)
    print(f"SDK schedules matched for {len(expected)} served and {len(rejected)} ignored exports")


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with TABLE.open(newline="") as stream:
        table = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="femu-schedule-sdk-") as directory:
        compare_sdk(Path(directory), native, reference, sdk)
    for profile in ("strict", "emulator"):
        for source in ("sdk", "manifest"):
            rows = [r for r in table if r["Profile"] == profile and r["Source"] == source]
            with tempfile.TemporaryDirectory(prefix="femu-schedule-zone-") as directory:
                compare(Path(directory), profile, source, rows, native, reference, sdk)
    print(f"Schedule zones matched for {len(table)} cases")


if __name__ == "__main__":
    main()
