"""Check end-user Auth sign-up display validation and account writes through public HTTP."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import HEADERS, ROOT, ROUTE, running

SIGN_UP = "/identitytoolkit.googleapis.com/v1/accounts:signUp?key=local-fixture"
DISPLAY_ERROR = "INVALID_ARGUMENT : displayName must not contain control characters"
LOCAL_ID_ERROR = "UNEXPECTED_PARAMETER : User ID"
ORIGINAL_NAME = "Original anonymous name"
ORDINARY_NAME = ' Renée "🌱"\u00a0'
CONTROL_NAMES = {
    "Nul": "a\u0000b",
    "C0Last": "a\u001fb",
    "Del": "a\u007fb",
    "C1First": "a\u0080b",
    "C1Last": "a\u009fb",
}
DISPLAY_VALUES = {"Null": None, "Number": 7, "Array": [None], "Object": {"name": "ordinary"}, "Text": ORDINARY_NAME, **CONTROL_NAMES}
LOCAL_IDS = {"Null": None, "Text": "client-chosen-id", "Number": 7}


def http_json(address, method, path, body=None, headers=HEADERS):
    connection = http.client.HTTPConnection(address, timeout=5)
    try:
        payload = json.dumps(body) if body is not None else None
        connection.request(method, path, payload, headers)
        response = connection.getresponse()
        return response.status, json.load(response)
    finally:
        connection.close()


def sign_up(address, body):
    return http_json(address, "POST", SIGN_UP, body, {"Content-Type": "application/json"})


def accounts(address):
    status, result = http_json(address, "GET", ROUTE + ":batchGet?maxResults=100")
    assert status == 200, result
    return {user["localId"]: user for user in result.get("users", [])}


def request_body(address, index, case):
    credentials = case["Credentials"]
    body = {}
    original_uid = None
    if credentials == "Upgrade":
        status, original = sign_up(address, {"displayName": ORIGINAL_NAME})
        assert status == 200, original
        original_uid = original["localId"]
        body["idToken"] = original["idToken"]
    if credentials in {"Password", "Upgrade", "MissingPassword"}:
        body["email"] = f"signup-{index}@example.test"
    if credentials in {"Password", "Upgrade", "MissingEmail"}:
        body["password"] = "signup-fixture-password"
    if case["Display"] in DISPLAY_VALUES:
        body["displayName"] = DISPLAY_VALUES[case["Display"]]
    if case["LocalId"] in LOCAL_IDS:
        body["localId"] = LOCAL_IDS[case["LocalId"]]
    return body, original_uid


def expected_error(case):
    if case["LocalId"] in {"Text", "Number"}:
        return LOCAL_ID_ERROR
    if case["Display"] in CONTROL_NAMES:
        return DISPLAY_ERROR
    return {"MissingEmail": "MISSING_EMAIL", "MissingPassword": "MISSING_PASSWORD"}.get(case["Credentials"])


def exercise_case(address, index, case):
    body, original_uid = request_body(address, index, case)
    before = accounts(address)
    status, result = sign_up(address, body)
    after = accounts(address)
    error = expected_error(case)
    if error is not None:
        assert status == 400 and result["error"]["message"] == error, (case, status, result)
        assert after == before, (case, "a refused sign-up changed the account listing")
        return status, error

    assert status == 200, (case, result)
    uid = result["localId"]
    if original_uid is None:
        assert uid not in before and after.keys() == before.keys() | {uid}, case
    else:
        assert uid == original_uid and after.keys() == before.keys(), case
    expected_name = ORIGINAL_NAME if original_uid is not None else None
    if case["Display"] == "Text":
        expected_name = ORDINARY_NAME
    assert after[uid].get("displayName") == expected_name, (case, after[uid])
    if case["Profile"] != "Emulator":
        assert result.get("displayName") == expected_name, (case, result)
    assert after[uid].get("email") == body.get("email"), (case, after[uid])
    return status, after[uid].get("displayName")


def exercise(directory, cases, binary, reference, portctl):
    observed = {}
    for mode in ("Strict", "Emulator", "Exact"):
        folder = directory / mode
        folder.mkdir(parents=True)
        config = folder / "fireemu.json"
        profile(config, mode)
        with running(binary, reference, config, [], portctl) as address:
            for index, case in enumerate(cases):
                if case["Profile"] == mode:
                    observed[index] = exercise_case(address, index, case)
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path, nargs="?")
    parser.add_argument("--native-only", action="store_true")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    if args.native_only == (args.reference is not None):
        parser.error("provide a reference binary or use --native-only")
    with (ROOT / "verification/pict/auth-signup-display.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="auth-signup-display-") as scratch:
        root = Path(scratch)
        if args.reference is not None:
            reference = exercise(root / "reference", cases, args.reference.resolve(), True, args.portctl)
        native = exercise(root / "native", cases, args.native.resolve(), False, args.portctl)
        if args.reference is not None:
            assert native == reference
    print(f"{len(cases)} sign-up display cases passed ({'native only' if args.native_only else 'native and Rust'})")


if __name__ == "__main__":
    main()
