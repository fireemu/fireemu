"""Compare v1 schedule time zones in the Functions inventory with the Rust daemon."""

import json
from pathlib import Path
import sys
import tempfile

from functions_admin_list import inventory


FIXTURE = """
const v1 = require("firebase-functions/v1");
exports.implicit = v1.pubsub.schedule("every 5 minutes").onRun(context => {});
exports.absent = v1.runWith({preserveExternalChanges: true}).pubsub.schedule("every 5 minutes").onRun(context => {});
exports.utc = v1.pubsub.schedule("every 5 minutes").timeZone("UTC").onRun(context => {});
exports.named = v1.pubsub.schedule("every 5 minutes").timeZone("Asia/Tokyo").onRun(context => {});
"""


def schedules(binary, reference, root):
    scratch = root / ("rust" if reference else "native")
    scratch.mkdir()
    (status, body), = inventory(binary, root, scratch, reference, enqueue=False)
    assert status == 200, body
    return {entry["name"]: entry["trigger"] for entry in body["functions"]}


def main():
    native, reference, sdk = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="femu-schedule-zone-") as directory:
        root = Path(directory)
        (root / "node_modules").symlink_to(sdk, target_is_directory=True)
        (root / "package.json").write_text('{"name":"schedule-zone","main":"index.cjs"}')
        (root / "index.cjs").write_text(FIXTURE)
        (root / "settings.json").write_text(json.dumps({
            "schemaVersion": 1, "profile": "emulator", "functions": {"source": "."},
        }))
        rust = schedules(reference, True, root)
        actual = schedules(native, False, root)
        zones = {"implicit": None, "absent": None, "utc": "UTC", "named": "Asia/Tokyo"}
        assert actual.keys() == rust.keys() == zones.keys(), (actual, rust)
        for name in rust:
            assert actual[name]["kind"] == rust[name]["kind"] == "schedule"
            assert actual[name]["schedule"] == rust[name]["schedule"] == "every 5 minutes"
            assert actual[name]["timeZone"] == rust[name]["timeZone"] == zones[name], (name, actual, rust)
        print("v1 schedule discovery passed for omitted and named time zones")


if __name__ == "__main__":
    main()
