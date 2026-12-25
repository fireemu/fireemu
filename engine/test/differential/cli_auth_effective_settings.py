"""Compare the effective Auth settings of imported, reset and named projects."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import shutil
import tempfile
from urllib.parse import urlsplit

from cli_auth_dynamic_project import ADMIN, request, settings, update
from cli_auth_file_roundtrip import ACCOUNT, HEADERS, PROJECT, ROOT, artifact, running, write_config
from cli_auth_file_roundtrip import request as account_request


def control(ready, path, data):
    information = json.loads(ready.read_text())
    address = urlsplit(information["controlUrl"]).netloc
    assert address.startswith("127.0.0.1:")
    connection = http.client.HTTPConnection(address, timeout=5)
    try:
        headers = HEADERS | {"Authorization": "Bearer " + information["controlToken"]}
        connection.request("POST", "/v1/" + path, json.dumps(data), headers)
        response = connection.getresponse()
        assert response.status == 200, (path, response.status)
        response.read()
    finally:
        connection.close()


def projected(address, project=PROJECT):
    document = request(address, ADMIN.replace(PROJECT, project))
    return settings(document) | {"Tenants": document.get("multiTenant", {}).get("allowTenants", False)}


def run_case(folder, reference, binary, case, portctl):
    cfg, out = folder / "fireemu.json", folder / "out"
    write_config(cfg, case["Profile"].lower())
    parsed = json.loads(cfg.read_text())
    if case["Override"] in ("AllOff", "AllOn"):
        enabled = case["Override"] == "AllOn"
        parsed["auth"] = {"signIn": {"allowDuplicateEmails": enabled},
                          "client": {"permissions": {"disabledUserSignup": enabled, "disabledUserDeletion": enabled}}}
    elif case["Override"] == "Partial":
        parsed["auth"] = {"client": {"permissions": {"disabledUserSignup": True}}}
    cfg.write_text(json.dumps(parsed))
    with running(binary, reference, cfg, ["--import", str(folder / "source"), "--export-on-exit", str(out)], portctl) as address:
        effective = projected(address)
        observed = {"startup": effective}
        ready = folder / "ready.json"
        if case["Operation"] == "Reset":
            update(address, ("Privacy", "Duplicate"), False, True)
            changed = projected(address)
            control(ready, "sessions/default/reset", {})
            observed["reset"] = projected(address)
            assert observed["reset"] == changed, observed
            status, body = account_request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
            assert status == 200 and not body.get("users"), status
        if case["Operation"] == "Named":
            second = "demo-effective-second"
            control(ready, "sessions", {"project": second})
            observed["named"] = projected(address, second)
            update(address, ("Privacy", "Duplicate"), False, True)
            observed["named_after_default_edit"] = projected(address, second)
            assert observed["named_after_default_edit"] == observed["named"], observed
            control(ready, f"sessions/{second}/reset", {})
            observed["named_after_reset"] = projected(address, second)
            assert observed["named_after_reset"] == observed["named"], observed
    observed["export"] = artifact(out)
    return observed



def read_without_import(root, binary, reference, portctl):
    config = root / "fireemu.json"
    write_config(config, "emulator")
    parsed = json.loads(config.read_text())
    parsed["auth"] = {"signIn": {"allowDuplicateEmails": True},
                      "client": {"permissions": {"disabledUserDeletion": True}}}
    config.write_text(json.dumps(parsed))
    with running(binary, reference, config, [], portctl) as address:
        assert projected(address) == {
            "Privacy": False, "Duplicate": True, "Signup": False, "Deletion": True, "Tenants": False,
        }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    reference, native = args.reference.resolve(), args.native.resolve()
    with (ROOT / "verification/pict/cli-auth-effective-settings.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="cli-auth-effective-") as scratch:
        root = Path(scratch)
        cfg = root / "fireemu.json"
        write_config(cfg, "strict")
        for flag_set, enabled in (("Enabled", True), ("Disabled", False)):
            seed = root / flag_set
            with running(reference, True, cfg, ["--export-on-exit", str(seed)], args.portctl) as address:
                status, body = account_request(address, ":batchCreate", {"users": [ACCOUNT]})
                assert status == 200 and "error" not in body
                update(address, ("Privacy", "Duplicate", "Signup", "Deletion"), enabled, False)
        for binary, is_reference in ((reference, True), (native, False)):
            read_without_import(root, binary, is_reference, args.portctl)
        for index, case in enumerate(cases, 1):
            results = []
            for binary, is_reference in ((reference, True), (native, False)):
                folder = root / f"case-{index}-{'rust' if is_reference else 'native'}"
                folder.mkdir()
                source = folder / "source"
                shutil.copytree(root / case["FileFlags"], source)
                if case["Sidecar"] == "Absent":
                    (source / "auth_export/fireemu-auth-settings.json").unlink()
                results.append(run_case(folder, is_reference, binary, case, args.portctl))
            assert results[0] == results[1], (case, results)
    print(f"Auth effective project settings matched in all {len(cases)} rows")


if __name__ == "__main__":
    main()
