"""Compare the App Check services object through public config inspection and startup."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/appcheck-service-fields.tsv"
KEYS = {"appCheck.services." + service for service in ("auth", "firestore", "storage")} | {"appCheck.storageServerRequests"}


def cases():
    values = {"null": None, "number": 1, "bool": True, "object": {}, "array": [], "empty": "", "typo": "OFF"}
    with TABLE.open(newline="") as table:
        for row in csv.DictReader(table, delimiter="\t"):
            name, mode = row["Service"], row["Mode"]
            services = {name: values.get(mode, mode)}
            other = row["Other"]
            if other == "anotherService":
                services["storage" if name == "auth" else "auth"] = "unenforced"
            if other in ("firstUnknown", "lastUnknown"):
                services["a" if other == "firstUnknown" else "zzz"] = "off"
            block = {"services": services}
            if row["Enabled"] != "absent":
                block["enabled"] = row["Enabled"] == "yes"
            requests = row["StorageRequests"]
            if requests != "absent":
                block["storageServerRequests"] = values.get(requests, requests)
            yield row["Profile"], block
    for value in (None, False, [], 1, "auth"):
        yield "strict", {"services": value}
    yield "strict", {"storageServerRequests": "bad", "apps": [{}]}
    yield "strict", {"storageServerRequests": "bad", "enabled": 1}
    yield "strict", {"storageServerRequests": "bad", "services": []}
    yield "strict", {"storageServerRequests": "LOOPBACK"}
    yield "default", {}
    yield "default", {"services": {}}
    yield "strict", {"services": {"Auth": "off"}}
    yield "emulator", {"services": {"": "off"}}
    yield "emulator", {"services": {"データベース": "off"}}
    yield "strict", {"services": [], "enabled": None}
    yield "emulator", {"services": [], "apps": [{}]}
    yield "strict", {"services": {"storage": "enforced", "auth": "off", "firestore": "unenforced"}}
    yield "strict", {"services": {"storage": "invalid", "auth": "enforced"}}


def outcome(binary, args):
    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    if result.returncode == 0 and args[0] == "config":
        rows = [row for row in json.loads(result.stdout) if row["key"] in KEYS]
        assert len(rows) == len(KEYS) and {row["key"] for row in rows} == KEYS
        return 0, rows, result.stderr
    return result.returncode, result.stdout, result.stderr


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    failures = []
    accepted = refused = 0
    with tempfile.TemporaryDirectory(prefix="appcheck-services-") as root:
        path = Path(root) / "config.json"
        ready = Path(root) / "ready.json"
        display = ["config", "show", "--config", path, "--json"]
        start = ["up", "--config", path, "--only", "appcheck", "--owner-stdin", "--ready-file", ready,
                 "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
        for profile, block in cases():
            config = {"schemaVersion": 1, "appCheck": block}
            if profile != "default":
                config["profile"] = profile
            path.write_text(json.dumps(config))
            expected = outcome(reference, display)
            if expected[0] == 0:
                accepted += 1
                commands = [display]
            else:
                refused += 1
                assert expected[:2] == (1, b"") and expected[2].startswith(f"error: {path}: ".encode()), expected
                if outcome(reference, start) != expected or ready.exists():
                    raise AssertionError(config)
                commands = [display, start]
            for args in commands:
                actual = outcome(native, args)
                if actual != expected or ready.exists():
                    failures.append((args[0], config, expected, actual))
    assert not failures, (len(failures), failures[:2])
    print(f"App Check services matched for {accepted} accepted configurations and {refused} refusals on both commands")


if __name__ == "__main__":
    main()
