"""Compare provider profiles before and after exporting ordinary account files."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from cli_auth_activity_times import snapshot
from cli_auth_exact_sidecar import profile
from cli_auth_file_defaults import lookup
from cli_auth_file_roundtrip import ACCOUNT, ROOT, launch, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, seed


def users(case):
    item = {"providerId": "oidc.example", "rawId": "reader-1"}
    identity = case["Identity"]
    if identity == "RawMissing":
        del item["rawId"]
    elif identity == "BlankId":
        item.update(providerId="")
    elif identity == "MissingId":
        del item["providerId"]
    elif identity == "Unicode":
        item.update(rawId="東京/一%二")
    elif identity == "NullId":
        item.update(providerId=None)
    elif identity == "RawEmpty":
        item.update(rawId="")
    elif identity == "InvalidRaw":
        item.update(rawId=3)
    item.update({
        "Absent": {}, "Full": {"displayName": "Reader", "photoUrl": "https://example.test/icon", "email": "reader@example.test"},
        "Aliases": {"screenName": "Reader", "phoneNumber": "+15555550110", "federatedId": "other"},
        "Blank": {"displayName": "", "photoUrl": ""}, "EmptyEmail": {"email": ""},
        "Extra": {"unrecognized": "text"}, "Control": {"screenName": "a\tb"}, "Number": {"displayName": 3},
    }[case["Details"]])
    layout = case["Layout"]
    count = {"Seventeen": 16, "Sixteen": 15, "FullDerived": 15, "Pair": 1}.get(layout, 0)
    providers = [{"providerId": f"oidc.demo{n}", "rawId": f"part-{n}"} for n in range(count)] + [item]
    user = ACCOUNT | {"providerUserInfo": providers}
    if case["AccountEmail"] == "Empty":
        user["email"] = ""
    elif case["AccountEmail"] == "Omitted":
        del user["email"]
    if layout == "NoProvider":
        del user["providerUserInfo"]
    if layout in {"Derived", "FullDerived"}:
        providers.append({"providerId": "password"})
    if layout in {"Phone", "FullDerived"}:
        user["phoneNumber"] = "+15555550110"
        providers.append({"providerId": "phone", "rawId": user["phoneNumber"]})
    if layout == "Shared":
        return [{"localId": "another", "providerUserInfo": [item]}, user]
    return [user]


def observe(folder, engine, case):
    folder.mkdir()
    config, source, target = folder / "config.json", folder / "input", folder / "output"
    profile(config, case["Profile"])
    seed(source, [])
    seed(target, [])
    (source / ACCOUNTS_PATH).write_text(json.dumps({
        "kind": "identitytoolkit#DownloadAccountResponse", "users": users(case)}))
    before, prior = snapshot(source), snapshot(target)
    flags = ["--import", str(source), "--export-on-exit", str(target)]
    if (case["Layout"] == "Seventeen" or case["AccountEmail"] == "Empty"
            or case["Details"] in {"Control", "Extra", "Number"}
            or case["Identity"] in {"InvalidRaw", "MissingId", "NullId"}):
        ready = folder / "ready.json"
        result = subprocess.run(launch(*engine, config, ready, flags, None), cwd=folder, input=b"",
                                capture_output=True, timeout=10)
        if result.returncode != 1 or ready.exists():
            raise AssertionError((case, result.returncode))
        assert (b"--import" if engine[1] else b"cannot import Auth accounts:") in result.stderr
        assert snapshot(source) == before and snapshot(target) == prior
        return None
    with running(*engine, config, flags, None) as host:
        first = lookup(host)
        assert snapshot(target) == prior
    assert snapshot(source) == before
    saved = json.loads((target / ACCOUNTS_PATH).read_text())
    with running(*engine, config, ["--import", str(target)], None) as host:
        restored = lookup(host)
    return first, saved, restored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "cli-auth-file-providers" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / table).open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory(prefix="auth-file-providers-") as tmp:
        for n, case in enumerate(cases):
            rust = observe(Path(tmp) / f"rust-{n}", (args.reference.resolve(), True), case)
            try:
                native = observe(Path(tmp) / f"native-{n}", (args.native.resolve(), False), case)
            except RuntimeError as error:
                native = str(error)[:180]
            if rust != native:
                differences.append((case, rust, native))
        # The current native store has a fixed limit. It must refuse the entire file before output.
        limit = dict(Profile="Strict", Layout="Seventeen", Identity="Ordinary", Details="Full", AccountEmail="Present")
        observe(Path(tmp) / "native-capacity", (args.native.resolve(), False), limit)
    for item in differences:
        print(item)
    assert not differences, f"{len(differences)} of {len(cases)} provider file cases differ"
    print(f"{len(cases)} provider file cases match")


if __name__ == "__main__":
    main()
