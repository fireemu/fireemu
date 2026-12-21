"""Compare ordinary dynamic Auth project settings in Rust and native CLI artifacts."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from cli_auth_file_roundtrip import ACCOUNT, HEADERS, PROJECT, ROOT, artifact, launch, running, write_config
from cli_auth_file_roundtrip import request as account_request

ADMIN = f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config"
EMULATOR = f"/emulator/v1/projects/{PROJECT}/config"
PATHS = {
    "Privacy": ("emailPrivacyConfig", "enableImprovedEmailPrivacy"),
    "Duplicate": ("signIn", "allowDuplicateEmails"),
    "Signup": ("client", "permissions", "disabledUserSignup"),
    "Deletion": ("client", "permissions", "disabledUserDeletion"),
}


def request(address, path, data=None):
    assert address.startswith("127.0.0.1:")
    connection = http.client.HTTPConnection(address, timeout=5)
    try:
        connection.request("PATCH" if data is not None else "GET", path,
                           json.dumps(data) if data is not None else None, HEADERS)
        response = connection.getresponse()
        assert response.status == 200, (path, response.status)
        return json.loads(response.read())
    finally:
        connection.close()


def settings(document):
    values = {}
    for name, members in PATHS.items():
        parent = document
        for key in members[:-1]:
            parent = parent.get(key, {})
        values[name] = parent.get(members[-1], False)
    return values


def update(address, cases, enabled, emulator):
    data = {}
    for name in cases:
        parent = data
        members = PATHS[name]
        for key in members[:-1]:
            parent = parent.setdefault(key, {})
        parent[members[-1]] = enabled
    path = EMULATOR if emulator else ADMIN + "?updateMask=" + ",".join(".".join(PATHS[name]) for name in cases)
    request(address, path, data)


def produce(root, index, case, binary, reference, portctl):
    profile = case["Profile"].lower()
    folder = root / f"case-{index}-{'rust' if reference else 'native'}"
    folder.mkdir()
    config, output = folder / "fireemu.json", folder / "out"
    write_config(config, profile)
    flags = ["--export-on-exit", str(output)]
    if case["Destination"] == "Replace":
        with running(binary, reference, config, flags, portctl) as address:
            status, response = account_request(address, ":batchCreate", {"users": [ACCOUNT]})
            assert status == 200 and "error" not in response
        flags = ["--import", str(output), "--export-on-exit"]
    changed = tuple(PATHS) if case["Setting"] == "Combined" else (case["Setting"],)
    enabled = case["Value"] == "Enabled"
    with running(binary, reference, config, flags, portctl) as address:
        update(address, changed, not enabled, case["Route"] == "Emulator")
        update(address, changed, enabled, case["Route"] == "Emulator")
        live = settings(request(address, ADMIN))
        assert all(live[name] == enabled for name in changed), (case, live)
    assert settings(artifact(output)["auth_export/config.json"]) == live, case
    return output, live


def restore(root, case, binary, reference, source, live, portctl):
    config = root / "fireemu.json"
    other = "strict" if case["Profile"] == "Emulator" else "emulator"
    override = not live["Privacy"] if case["StartupOverride"] == "Opposite" else None
    write_config(config, other, override)
    with running(binary, reference, config, ["--import", str(source)], portctl) as address:
        expected = live if override is None else live | {"Privacy": override}
        assert settings(request(address, ADMIN)) == expected, case
        if case["Destination"] == "Replace":
            status, body = account_request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
            assert status == 200 and body["users"][0]["email"] == ACCOUNT["email"]



def sparse_and_unsupported(root, engines, portctl):
    for binary, reference in engines:
        folder = root / ("rust-sparse" if reference else "native-sparse")
        folder.mkdir()
        config, output = folder / "fireemu.json", folder / "out"
        write_config(config, "strict")
        with running(binary, reference, config, ["--export-on-exit", str(output)], portctl):
            pass
        config_file = output / "auth_export/config.json"
        config_file.write_text(json.dumps({"signIn": {"allowDuplicateEmails": True}}))
        with running(binary, reference, config, ["--import", str(output)], portctl) as address:
            assert settings(request(address, ADMIN)) == {
                "Privacy": True, "Duplicate": True, "Signup": False, "Deletion": False,
            }
        if not reference:
            config_file.write_text(json.dumps({"signIn": {"allowDuplicateEmails": True, "unsupported": True}}))
            ready = folder / "unsupported-ready.json"
            command = launch(binary, reference, config, ready, ["--import", str(output), "--export-on-exit"], portctl)
            original = artifact(output)
            result = subprocess.run(command, cwd=folder, input=b"", capture_output=True, timeout=10)
            if result.returncode == 0 or ready.exists():
                raise AssertionError("Expected startup rejection without a ready file")
            assert str(output).encode() in result.stderr and artifact(output) == original

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    engines = ((args.reference.resolve(), True), (args.native.resolve(), False))
    with (ROOT / "verification/pict/cli-auth-dynamic-project.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="cli-auth-dynamic-project-") as scratch:
        root = Path(scratch)
        for index, case in enumerate(cases, 1):
            expected, actual = [produce(root, index, case, binary, reference, args.portctl)
                                for binary, reference in engines]
            assert expected[1] == actual[1] and artifact(expected[0]) == artifact(actual[0]), case
            restore(root, case, *engines[0], *actual, args.portctl)
            restore(root, case, *engines[1], *expected, args.portctl)
            for output, _ in (expected, actual):
                shutil.rmtree(output.parent)
        sparse_and_unsupported(root, engines, args.portctl)
    print(f"Dynamic Auth project settings matched in all {len(cases)} rows")


if __name__ == "__main__":
    main()
