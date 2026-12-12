"""Compare local email-link and fixture provider addresses with the pinned Rust CLI."""

import argparse
import csv
import json
from pathlib import Path
import random
import tempfile
from urllib.parse import urlencode

from auth_email_case import PAIRS
from auth_signup_display import http_json, sign_up
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import PROJECT, ROOT, request, running


def client(address, method, payload):
    path = f"/identitytoolkit.googleapis.com/v1/accounts:{method}?key=local-fixture"
    return http_json(address, "POST", path, payload, {"Content-Type": "application/json"})


def fixture_provider(address, index, email):
    claims = {"sub": f"fixture-{index}", "email": email, "email_verified": False}
    post = urlencode({"providerId": "google.com", "id_token": json.dumps(claims)})
    return client(address, "signInWithIdp", {"requestUri": "http://localhost", "postBody": post})


def lookup(address, uid, spelling):
    status, body = request(address, ":lookup", {"email": [spelling]})
    assert status == 200 and len(body.get("users", [])) == 1, (spelling, status)
    user = body["users"][0]
    assert user["localId"] == uid, spelling
    providers = [entry["email"] for entry in user.get("providerUserInfo", []) if entry["providerId"] == "google.com"]
    return user["email"], providers


def trial(address, index, route, spelling, pair):
    raw, lower = (f"{name}@row{index}.example.test" for name in pair)
    sent = raw if spelling.startswith("Raw") else lower
    entered = raw if spelling.endswith("Raw") else lower
    history = []
    uid = None
    if route in ("Signup", "Provider", "Confirm"):
        if route in ("Signup", "Confirm"):
            status, created = sign_up(address, {"email": raw, "password": "fixture-password"})
        else:
            status, created = fixture_provider(address, index, raw)
        assert status == 200, (index, route, created.get("error"))
        uid = created["localId"]
        history.append((created["email"], lookup(address, uid, lower)))
        if route == "Confirm":
            status, result = fixture_provider(address, index, raw)
            assert status == 200 and result.get("needConfirmation") is True, (index, status, result.get("error"))
            history.append((result["email"], lookup(address, uid, lower)))

    status, delivery = request(address, ":sendOobCode", {
        "requestType": "EMAIL_SIGNIN", "returnOobLink": True, "email": sent, "continueUrl": "http://localhost/finish"})
    assert status == 200, (index, delivery.get("error"))
    history.append(delivery["email"])

    def redeem(email):
        return client(address, "signInWithEmailLink", {"email": email, "oobCode": delivery["oobCode"]})

    # Lowercasing preserves the combining dot and does not fold sharp s to two letters.
    different = {"i\u0307": "i", "ß": "ss", "ος": "οσ"}.get(pair[1], "other")
    status, refused = redeem(f"{different}@row{index}.example.test")
    assert status == 400 and refused["error"]["message"].startswith("INVALID_EMAIL"), (index, status)
    history.append(refused["error"]["message"])
    status, result = redeem(entered)
    assert status == 200, (index, route, spelling, history, result.get("error"))
    assert result["isNewUser"] == (uid is None), index
    if uid is not None:
        assert result["localId"] == uid, index
    history.append((result["email"], lookup(address, result["localId"], raw), lookup(address, result["localId"], lower)))
    status, spent = redeem(entered)
    assert status == 400 and spent["error"]["message"].startswith("INVALID_OOB_CODE"), (index, status)
    return history


def run(folder, binary, reference, portctl, mode, cases):
    config = folder / "fireemu.json"
    profile(config, mode)
    observations = {}
    with running(binary, reference, config, [], portctl) as address:
        assert address.startswith("127.0.0.1:")
        if mode != "Emulator":
            path = f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=signIn.email.passwordRequired"
            status, _ = http_json(address, "PATCH", path, {"signIn": {"email": {"passwordRequired": False}}})
            assert status == 200, (mode, status)
        for index, case in enumerate(cases):
            if mode == case["Profile"]:
                observations[index] = trial(address, index, case["Route"], case["Spelling"], PAIRS[case["Address"]])
        rng = random.Random(793)
        for i in range(12):
            pieces = rng.choices(list(PAIRS.values()), k=rng.randrange(2, 9))
            pair = tuple("-".join(parts) for parts in zip(*pieces))
            index = len(cases) + i
            observations[index] = trial(address, index, "New", "RawLower", pair)
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-email-links.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="auth-email-links-") as tmp:
        for mode in ("Emulator", "Strict", "Exact"):
            expected = run(Path(tmp), args.reference.resolve(), True, args.portctl, mode, cases)
            actual = run(Path(tmp), args.native.resolve(), False, args.portctl, mode, cases)
            for index in expected:
                assert expected[index] == actual[index], (mode, index, expected[index], actual[index])
    print(f"{len(cases)} email-link rows and 36 randomized cases matched across three profiles")


if __name__ == "__main__":
    main()
