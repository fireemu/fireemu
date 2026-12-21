"""Compare App Check configuration field diagnostics at both public CLI entry points."""
import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/appcheck-config-fields.tsv"


def valid(index):
    return dict(appId=f"app-{index}", projectNumber=str(index + 1), projectId=f"project-{index}")


def cases():
    values = {"number": 12, "null": None, "object": {}, "array": [], "boolean": True}
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            index, field = int(row["Index"]), row["Field"]
            apps = [valid(i) for i in range(index + 1)]
            if row["Value"] == "missing":
                del apps[-1][field]
            else:
                apps[-1][field] = values[row["Value"]]
            yield row["Profile"], apps, f"appCheck.apps[{index}].{field} is required and must be a string"

    yield "emulator", [], None
    yield "strict", {}, "appCheck.apps must be an array"
    yield "strict", [valid(0), None], "appCheck.apps[1] must be an object"
    yield "strict", [valid(0), {}], "appCheck.apps[1].projectId is required and must be a string"
    yield "strict", [{"appId": False, "projectId": "p"}], "appCheck.apps[0].projectNumber is required and must be a string"
    yield "strict", [{"appId": None, "enabled": 1}], "appCheck.apps[0].enabled must be a boolean"
    yield "emulator", [valid(0), {"extra": True}], "unknown config key appCheck.apps[1].extra"
    yield "emulator", [valid(0), valid(0), {}], "appCheck.apps[2].projectId is required and must be a string"
    yield "strict", [{}] * 1024, "appCheck.apps[0].projectId is required and must be a string"
    yield "strict", [{}] * 1025, "appCheck.apps: at most 1024 apps may be configured"


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    compared = 0
    failures = []
    with tempfile.TemporaryDirectory(prefix="appcheck-config-fields-") as root:
        path = Path(root) / "config.json"
        ready = Path(root) / "ready.json"
        start = ["up", "--only", "appcheck", "--config", path, "--owner-stdin", "--ready-file", ready,
                 "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
        # Other config-file failures share the same exit status. Keep their service-specific messages separate.
        for text in (None, "{", '{"schemaVersion":1,"profile":false}'):
            if text is not None:
                path.write_text(text)
            for binary in (reference, native):
                result = subprocess.run([binary, *start], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                if result.returncode != 1 or result.stdout or (not result.stderr) or ready.exists():
                    raise AssertionError(result)
        for profile, apps, message in cases():
            path.write_text(json.dumps(dict(schemaVersion=1, profile=profile, appCheck=dict(apps=apps))))
            display = ["config", "show", "--config", path, "--json"]
            if message is None:
                for binary in (reference, native):
                    output = subprocess.check_output([binary, *display], timeout=5)
                    assert [row["value"] for row in json.loads(output) if row["key"] == "appCheck.apps"] == [[]]
                continue
            expected = (1, b"", f"error: {path}: {message}\n".encode())
            for args in (display, start):
                for binary in (reference, native):
                    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                    actual = (result.returncode, result.stdout, result.stderr)
                    if ready.exists():
                        raise AssertionError("Unexpected ready file")
                    if binary == reference:
                        assert actual == expected, (message, result.returncode, result.stderr)
                    elif actual != expected:
                        failures.append((args[0], message, result.returncode, result.stderr))
                compared += 1
    assert not failures, (len(failures), failures[:2])
    print(f"{compared} App Check field diagnostics matched, plus an empty app list and three config-file exit statuses")


if __name__ == "__main__":
    main()
