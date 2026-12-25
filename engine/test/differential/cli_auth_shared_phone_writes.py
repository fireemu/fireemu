"""Compare updates, links and file publication for shared Auth phone numbers."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import PROJECT, ROOT, artifact, request, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH
from cli_auth_multi_user import seed
from cli_auth_phone_accounts import NUMBERS, accounts


def setup(root, mode):
    root.mkdir()
    config, source = root / "config.json", root / "source"
    profile(config, mode)
    seed(source, accounts({"Primary": "Shared", "Factor": "Absent"}))
    return config, source


def update(root, case, engine, portctl):
    config, source = setup(root, case["Profile"])
    output = root / "output"
    uid = "alpha" if case["Owner"] == "First" else "zulu"
    changes = {"Keep": {}, "Null": {"phoneNumber": None}, "Same": {"phoneNumber": NUMBERS[0]},
               "New": {"phoneNumber": NUMBERS[1]}, "Clear": {"deleteProvider": ["phone"]},
               "SetClear": {"phoneNumber": NUMBERS[0], "deleteProvider": ["phone"]}}[case["Operation"]]
    with running(*engine, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        status, body = request(address, ":update", {"localId": uid, "displayName": "Changed"} | changes)
        assert status == (400 if case["Operation"] == "Same" else 200), (case, status, body)
        if status == 400:
            assert body["error"]["message"] == "PHONE_NUMBER_EXISTS"
        by_phone = [request(address, ":lookup", {"phoneNumber": [number]}) for number in NUMBERS[:2]]
    return status, body, by_phone, artifact(output)[ACCOUNTS_PATH.as_posix()]


def api(address, method, path, body=None):
    connection = http.client.HTTPConnection(address, timeout=5)
    try:
        connection.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def link(root, mode, engine, portctl):
    config, source = setup(root, mode)
    prefix = "/identitytoolkit.googleapis.com/v1/accounts:"
    output = root / "output"
    with running(*engine, config, ["--import", str(source), "--export-on-exit", str(output)], portctl) as address:
        def challenge():
            status, ticket = api(address, "POST", prefix + "sendVerificationCode?key=k", {"phoneNumber": NUMBERS[0]})
            assert status == 200, ticket
            status, listing = api(address, "GET", f"/emulator/v1/projects/{PROJECT}/verificationCodes")
            assert status == 200, listing
            entry = next(row for row in listing["verificationCodes"] if row["sessionInfo"] == ticket["sessionInfo"])
            return {"sessionInfo": ticket["sessionInfo"], "code": entry["code"]}
        signin = prefix + "signInWithPhoneNumber?key=k"
        status, signed = api(address, "POST", signin, challenge())
        assert status == 200 and signed["localId"] == "alpha"
        payload = challenge() | {"idToken": signed["idToken"]}
        conflict = api(address, "POST", signin, payload)
        assert conflict[0] == 400 and conflict[1]["error"]["message"] == "PHONE_NUMBER_EXISTS", conflict[0]
        replay = api(address, "POST", signin, payload)
        assert replay[0] == 400 and replay[1]["error"]["message"] == "INVALID_SESSION_INFO"
        owners = request(address, ":lookup", {"phoneNumber": NUMBERS[:1]})
    return conflict, replay, owners, artifact(output)[ACCOUNTS_PATH.as_posix()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    engines = [(args.reference.resolve(), True), (args.native.resolve(), False)]
    with (ROOT / "verification/pict/cli-auth-shared-phone-writes.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory() as tmp:
        for i, case in enumerate(cases):
            a, b = [update(Path(tmp) / f"{i}-{j}", case, engine, args.portctl) for j, engine in enumerate(engines)]
            assert a == b, case
        for mode in ("Strict", "Emulator"):
            a, b = [link(Path(tmp) / f"link-{mode}-{j}", mode, engine, args.portctl) for j, engine in enumerate(engines)]
            assert a == b, mode
    print(f"{len(cases)} shared phone updates and both link profiles matched")


if __name__ == "__main__":
    main()
