"""Compare multiple ordinary Auth users through the CLI artifact lifecycle."""

import argparse
import csv
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from cli_auth_activity_times import LOGIN, REFRESH
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ACCOUNT, ROOT, artifact, launch, request, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, PHONE, TOTP, USER


def seed(folder, users):
    (folder / ACCOUNTS_PATH.parent).mkdir(parents=True)
    (folder / "firebase-export-metadata.json").write_text(json.dumps({
        "version": "15.28.2", "auth": {"version": "15.28.2", "path": "auth_export"}}))
    (folder / "auth_export/config.json").write_text("{}")
    (folder / ACCOUNTS_PATH).write_text(json.dumps({"kind": "identitytoolkit#DownloadAccountResponse", "users": users}))


def users(case, file_source):
    ids = ([] if case["Count"] == "Empty" else ["zulu"] if case["Count"] == "One" else
           [f"user-{i:02d}" for i in reversed(range(20))] if case["Count"] == "Large" else ["zulu", "alpha", "middle"])
    factors = {"None": [], "Phone": [PHONE], "Mixed": [TOTP, PHONE]}[case["Factors"]]
    result = []
    for i, uid in enumerate(ids):
        row = (USER if file_source else ACCOUNT) | {"localId": uid, "email": f"{uid}@example.test"}
        if file_source:
            row["lastLoginAt"] = str(1740960000123 + i)
            row["lastRefreshAt"] = f"2026-02-01T08:00:00.{i + 1:09d}Z"
        if factors:
            row["mfaInfo"] = factors
        result.append(row)
    return result


def exercise(root, case, binary, reference, portctl):
    root.mkdir()
    config, output, source = root / "fireemu.json", root / "output", root / "source"
    profile(config, case["Profile"])
    file_source = case["Source"] == "File"
    records = users(case, file_source)
    flags = ["--export-on-exit", str(output)]
    if file_source:
        seed(source, records)
        original = artifact(source)
        flags.extend(["--import", str(source)])
    with running(binary, reference, config, flags, portctl) as address:
        if not file_source and records:
            status, response = request(address, ":batchCreate", {"users": records})
            assert status == 200 and "error" not in response, (case, response)
        status, response = request(address, ":lookup", {"localId": [u["localId"] for u in records]}) if records else (200, {})
        assert status == 200, (case, response)
        found = response.get("users", [])
        assert len(found) == len(records), (case, response)
        by_id = {u["localId"]: u for u in found}
        view = {uid: by_id[uid].get("mfaInfo", []) for uid in by_id}
    if file_source:
        assert artifact(source) == original
    saved = artifact(output)[ACCOUNTS_PATH.as_posix()]
    assert [u["localId"] for u in saved["users"]] == [u["localId"] for u in records], (case, saved)
    return view, saved


def restore(root, case, source, binary, reference, portctl):
    root.mkdir()
    local, config, output = root / "input", root / "fireemu.json", root / "output"
    shutil.copytree(source, local)
    original = artifact(local)
    profile(config, case["Profile"])
    with running(binary, reference, config, ["--import", str(local), "--export-on-exit", str(output)], portctl) as address:
        records = original[ACCOUNTS_PATH.as_posix()]["users"]
        if records:
            status, body = request(address, ":lookup", {"localId": [u["localId"] for u in records]})
            assert status == 200 and len(body.get("users", [])) == len(records), body
    assert artifact(local) == original and artifact(output)[ACCOUNTS_PATH.as_posix()] == original[ACCOUNTS_PATH.as_posix()]


def refuse(root, records, binary, reference, portctl):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "source", root / "preserve"
    profile(config, "Strict")
    seed(source, records)
    before = artifact(source)
    output.mkdir()
    (output / "keep.txt").write_text("unchanged")
    ready = root / "ready.json"
    command = launch(binary, reference, config, ready, ["--import", str(source), "--export-on-exit", str(output)], portctl)
    result = subprocess.run(command, cwd=root, input=b"", capture_output=True, timeout=15)
    if result.returncode == 0 or ready.exists():
        raise AssertionError("Expected startup rejection without a ready file")
    assert artifact(source) == before and (output / "keep.txt").read_text() == "unchanged"
    assert sorted(p.name for p in output.iterdir()) == ["keep.txt"]


def shared_email(root, binary, reference, portctl):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "source", root / "output"
    profile(config, "Strict")
    records = [USER | {"localId": uid, "email": "shared@example.test"} for uid in ("zulu", "alpha", "middle")]
    seed(source, records)
    with running(binary, reference, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        status, response = request(address, ":lookup", {"email": ["shared@example.test"]})
        assert status == 200 and len(response.get("users", [])) == 3, response
        owners = [user["localId"] for user in response["users"]]
        status, response = request(address, ":delete", {"localId": "alpha"})
        assert status == 200, response
        status, response = request(address, ":lookup", {"email": ["shared@example.test"]})
        assert status == 200 and len(response.get("users", [])) == 2, response
        remaining = [user["localId"] for user in response["users"]]
    saved = artifact(output)[ACCOUNTS_PATH.as_posix()]["users"]
    return owners, remaining, [u["localId"] for u in saved]


def update_first(root, binary, reference, portctl):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "source", root / "output"
    profile(config, "Strict")
    records = [USER | {"localId": uid, "email": f"{uid}@example.test"} for uid in ("zulu", "alpha", "middle")]
    seed(source, records)
    with running(binary, reference, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        status, response = request(address, ":update", {"localId": "zulu", "disabled": True})
        assert status == 200, response
    return [u["localId"] for u in artifact(output)[ACCOUNTS_PATH.as_posix()]["users"]]


def reorder_lifecycle(root, binary, reference, portctl, operation):
    root.mkdir()
    config, source, output = root / "fireemu.json", root / "source", root / "output"
    profile(config, "Strict")
    records = [USER | {"localId": uid, "email": f"{uid}@example.test"} for uid in ("zulu", "alpha", "middle")]
    seed(source, records)
    with running(binary, reference, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        if operation == "recreate":
            status, response = request(address, ":delete", {"localId": "zulu"})
            assert status == 200, response
            status, response = request(address, ":batchCreate", {"users": [ACCOUNT | {"localId": "zulu", "email": "zulu@example.test"}]})
        else:
            status, response = request(address, ":batchCreate", {"allowOverwrite": True, "users": [ACCOUNT | {"localId": "zulu", "email": "zulu@example.test"}]})
        assert status == 200 and "error" not in response, response
    return [u["localId"] for u in artifact(output)[ACCOUNTS_PATH.as_posix()]["users"]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/cli-auth-multi-user.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="cli-auth-multi-") as temp:
        root = Path(temp)
        for i, case in enumerate(cases):
            results = [exercise(root / f"{i}-{label}", case, binary.resolve(), is_rust, args.portctl)
                       for binary, is_rust, label in ((args.reference, True, "rust"), (args.native, False, "native"))]
            assert results[0] == results[1], (case, results)
            restore(root / f"restore-{i}-rust", case, root / f"{i}-native/output", args.reference.resolve(), True, args.portctl)
            restore(root / f"restore-{i}-native", case, root / f"{i}-rust/output", args.native.resolve(), False, args.portctl)
        for operation in ("recreate", "overwrite"):
            order = [reorder_lifecycle(root / f"{operation}-{label}", binary.resolve(), ref, args.portctl, operation)
                     for binary, ref, label in ((args.reference, True, "rust"), (args.native, False, "native"))]
            assert order[0] == order[1], (operation, order)
        updated = [update_first(root / f"updated-{label}", binary.resolve(), ref, args.portctl)
                   for binary, ref, label in ((args.reference, True, "rust"), (args.native, False, "native"))]
        assert updated[0] == updated[1] == ["zulu", "alpha", "middle"], updated
        sharing = [shared_email(root / f"shared-{label}", binary.resolve(), ref, args.portctl)
                   for binary, ref, label in ((args.reference, True, "rust"), (args.native, False, "native"))]
        assert sharing[0] == sharing[1], sharing
        base = [USER | {"localId": uid, "email": f"{uid}@example.test"} for uid in ("zulu", "alpha", "middle")]
        invalid = [base[:1] + [base[1] | {"localId": "zulu"}] + base[2:],
                   base[:1] + [base[1] | {"email": "invalid"}] + base[2:],
                   base[:1] + [base[1] | {"lastLoginAt": LOGIN["Overflow"]}] + base[2:],
                   base[:1] + [base[1] | {"lastRefreshAt": REFRESH["Malformed"]}] + base[2:]]
        for i, records in enumerate(invalid):
            for binary, ref, label in ((args.reference, True, "rust"), (args.native, False, "native")):
                refuse(root / f"invalid-{i}-{label}", records, binary.resolve(), ref, args.portctl)
    print(f"{len(cases)} multiple-user Auth artifact cases match")


if __name__ == "__main__":
    main()
