"""Compare Auth project edits, publication and cross-import in the two CLIs."""

import argparse
import csv
import json
from pathlib import Path
import random
import subprocess
import tempfile

from cli_auth_dynamic_project import ADMIN, request
from cli_auth_exact_sidecar import profile, SIDECAR
from cli_auth_file_roundtrip import PROJECT, ROOT, artifact, launch, running


TENANT = "multiTenant.allowTenants"
CONFIG = "auth_export/config.json"
MEMBERS = ("multiTenant", "monitoring", "autodeleteAnonymousUsers", "notification",
           "smsRegionConfig", "mobileLinksConfig", "recaptchaConfig")


def envelope(members):
    return {"version": 2, "projectId": PROJECT, "namespaces": [], "project": {"configMembers": members}}


def snapshot(directory):
    return {f.relative_to(directory): f.read_bytes() for f in directory.rglob("*") if f.is_file()}


def read_settings(address):
    document = request(address, ADMIN)
    return {k: document[k] for k in (*MEMBERS, "client") if k in document}


def edits(kind, index):
    if kind == "Enable" or kind == "Disable":
        return [(TENANT, {"multiTenant": {"allowTenants": kind == "Enable"}})]
    if kind == "Clear":
        return [(TENANT, {})]
    if kind == "Parent":
        return [("multiTenant", {"multiTenant": {"allowTenants": False, "defaultTenantLocation": "us"}})]
    if kind == "Other":
        return [("client.permissions.disabledUserDeletion", {"client": {"permissions": {"disabledUserDeletion": True}}})]
    generator = random.Random(793 + index)
    patch = {"multiTenant": {"allowTenants": bool(generator.randrange(2))},
             "monitoring": {"requestLogging": {"enabled": bool(generator.randrange(2))}},
             "autodeleteAnonymousUsers": bool(generator.randrange(2)),
             "notification": {"defaultLocale": generator.choice(["en", "ja"])},
             "mobileLinksConfig": {"domain": "FIREBASE_DYNAMIC_LINK_DOMAIN"},
             "smsRegionConfig": {"allowlistOnly": {"allowedRegions": ["US", "JP"]}},
             "recaptchaConfig": {"phoneEnforcementState": "OFF"}}
    return [(TENANT, {"multiTenant": {"allowTenants": True}}), (",".join(patch), patch)]


def write_seed(source, initial, origin):
    for name, value in initial.items():
        file = source / name
        file.parent.mkdir(exist_ok=True, parents=True)
        file.write_text(json.dumps(value))
    if origin == "Absent":
        return
    members = {"multiTenant": {"allowTenants": origin == "Enabled"}}
    if origin == "Combined":
        members = {"monitoring": {"requestLogging": {"enabled": False}}, "autodeleteAnonymousUsers": True}
    sidecar = envelope(members)
    if origin == "Disabled":
        sidecar["version"] = 1
    (source / SIDECAR).write_text(json.dumps(sidecar, indent=2))


def exercise(folder, initial, index, case, binary, reference, portctl):
    folder.mkdir()
    cfg, source = folder / "fireemu.json", folder / "source"
    profile(cfg, case["Profile"])
    write_seed(source, initial, case["Origin"])
    original = snapshot(source)
    flags = ["--import", str(source), "--export-on-exit"]
    output = source
    if case["Publication"] == "Fresh":
        output = folder / "published"
        flags.append(str(output))
    with running(binary, reference, cfg, flags, portctl) as address:
        observed = [read_settings(address)]
        for mask, update in edits(case["Update"], index):
            request(address, ADMIN + "?updateMask=" + mask, update)
            observed.append(read_settings(address))
        assert snapshot(source) == original
    if source != output:
        assert snapshot(source) == original
    saved = artifact(output)
    assert saved["auth_export/accounts.json"] == initial["auth_export/accounts.json"]
    if case["Update"] in ("Enable", "Disable"):
        assert saved[SIDECAR]["project"]["configMembers"]["multiTenant"]["allowTenants"] is (case["Update"] == "Enable")
    if case["Update"] == "Clear" and case["Origin"] != "Combined":
        assert SIDECAR not in saved
    if case["Update"] == "Combined":
        assert set(saved[SIDECAR]["project"]["configMembers"]) == set(MEMBERS)
    if case["Update"] == "Other":
        assert saved[CONFIG]["client"]["permissions"]["disabledUserDeletion"] is True
    return observed, saved, output


def restart(folder, case, source, binary, reference, portctl):
    cfg, output = folder / "reload.json", folder / "reloaded"
    profile(cfg, "Emulator" if case["Profile"] == "Strict" else "Strict")
    original = snapshot(source)
    with running(binary, reference, cfg, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        settings = read_settings(address)
    assert snapshot(source) == original
    return settings, artifact(output)


def refusals(root, initial, native, portctl):
    folder = root / "invalid"
    folder.mkdir()
    cfg, source = folder / "fireemu.json", folder / "source"
    profile(cfg, "Emulator")
    write_seed(source, initial, "Absent")
    valid = envelope({"multiTenant": {"allowTenants": True}})
    for bad in (valid | {"version": 3}, valid | {"projectId": "another-project"},
                valid | {"namespaces": [{}]}, valid | {"unknown": 0},
                valid | {"project": valid["project"] | {"unknown": True}},
                envelope({"multiTenant": {"allowTenants": None}}),
                envelope({"multiTenant": {"allowTenants": False}, "_allowTenants": True}),
                envelope({"monitoring": {"unknown": False}}), envelope({"autodeleteAnonymousUsers": []}),
                envelope({"multiTenant": {"allowTenants": True}, "unexpected": True})):
        (source / SIDECAR).write_text(json.dumps(bad))
        before = snapshot(source)
        ready = folder / "ready.json"
        for flags in (["--import", str(source)], ["--export-on-exit", str(source)]):
            result = subprocess.run(launch(native, False, cfg, ready, flags, portctl),
                                    cwd=folder, capture_output=True, input=b"", timeout=10)
            assert result.returncode in (1, 2) and str(source).encode() in result.stderr, bad
            if ready.exists() or snapshot(source) != before:
                raise AssertionError(bad)
    (source / SIDECAR).write_text(json.dumps(valid))
    with running(native, False, cfg, ["--import", str(source), "--export-on-exit"], portctl) as address:
        request(address, ADMIN + "?updateMask=" + TENANT, {"multiTenant": {"allowTenants": False}})
        request(address, ADMIN + "?updateMask=authorizedDomains", {"authorizedDomains": ["example.test"]})
    assert json.loads((source / SIDECAR).read_text()) == envelope({"multiTenant": {"allowTenants": False}})
    assert "omitted Auth settings from export: authorizedDomains" in (folder / "daemon.log").read_text()


def publication_limits(root, initial, native, portctl):
    folder = root / "bounds"
    folder.mkdir()
    cfg, source = folder / "fireemu.json", folder / "source"
    profile(cfg, "Emulator")
    write_seed(source, initial, "Absent")
    flags = ["--import", str(source), "--export-on-exit"]
    settings = source / SIDECAR
    # The notification starts at depth three under project.configMembers. The store document is one level shallower.
    value = True
    for _ in range(61):
        value = {"child": value}
    with running(native, False, cfg, flags, portctl) as address:
        request(address, ADMIN + "?updateMask=notification", {"notification": value})
    assert json.loads(settings.read_text()) == envelope({"notification": value})
    before = snapshot(source)
    with running(native, False, cfg, flags, portctl, exit_codes=(1,)) as address:
        request(address, ADMIN + "?updateMask=notification", {"notification": {"child": value}})
    assert snapshot(source) == before
    assert "unsupported Auth project settings" in (folder / "daemon.log").read_text()

    # A valid file at the import limit must remain intact when an edit would make its successor too large.
    document = envelope({"notification": {"defaultLocale": ""}})
    limit = 128 * 1024
    padding = limit - len(json.dumps(document, separators=(",", ":")))
    document["project"]["configMembers"]["notification"]["defaultLocale"] = "x" * padding
    settings.write_text(json.dumps(document, separators=(",", ":")))
    with running(native, False, cfg, flags, portctl):
        pass
    assert settings.stat().st_size == limit and json.loads(settings.read_text()) == document
    before = snapshot(source)
    with running(native, False, cfg, flags, portctl, exit_codes=(1,)) as address:
        request(address, ADMIN + "?updateMask=" + TENANT, {"multiTenant": {"allowTenants": True}})
    assert snapshot(source) == before
    assert "exceed the supported file size" in (folder / "daemon.log").read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    engines = ((args.reference.resolve(), True), (args.native.resolve(), False))
    with (ROOT / "verification/pict/cli-auth-updated-settings.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="cli-auth-updated-settings-") as scratch:
        root = Path(scratch)
        cfg = root / "fireemu.json"
        profile(cfg, "Emulator")
        with running(*engines[0], cfg, ["--export-on-exit", str(root / "start")], args.portctl):
            pass
        initial = artifact(root / "start")
        for index, case in enumerate(cases):
            folders = [root / f"{index}-{slot}" for slot in range(2)]
            produced = [exercise(folder, initial, index, case, *engine, args.portctl)
                        for folder, engine in zip(folders, engines)]
            assert produced[0][:2] == produced[1][:2], (case, produced)
            restored = [restart(folders[slot], case, produced[1 - slot][2], *engine, args.portctl)
                        for slot, engine in enumerate(engines)]
            assert restored[0] == restored[1], (case, restored)
        refusals(root, initial, engines[1][0], args.portctl)
        publication_limits(root, initial, engines[1][0], args.portctl)
    print(f"Auth project edits matched in {len(cases)} rows including cross-import and refusal checks")


if __name__ == "__main__":
    main()
