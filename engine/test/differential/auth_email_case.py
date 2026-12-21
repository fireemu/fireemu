"""Compare Auth email writes, Unicode lookups and owner changes with the pinned Rust CLI."""

import argparse
import csv
import json
from pathlib import Path
import random
import tempfile

from auth_signup_display import sign_up
from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, request, running

# Keep the spellings explicit so the host Python Unicode version does not decide equivalence.
PAIRS = {
    "Ascii": ("Mixed", "mixed"),
    "Grow": ("İ", "i\u0307"),
    "Shrink": ("K", "k"),
    "Accent": ("ÉÇ", "éç"),
    "Final": ("ΟΣ", "ος"),
    "Medial": ("ΟΣΑ", "οσα"),
    "Initial": ("Σ", "σ"),
    "Marks": ("Α\u0301Σ\u0301", "α\u0301ς\u0301"),
    "Ignorable": ("A'Σ\u0345\u0301B", "a'σ\u0345\u0301b"),
    "Boundary": ("A-Σ", "a-σ"),
    "Supplementary": ("𐐀Σ", "𐐨ς"),
    "Mixed": ("KİΣ.İ", "ki\u0307σ.i\u0307"),
    "Distinct": ("ẞ", "ß"),
}


def views(address, raw, lower, uid, mode):
    result = []
    for selector in ({"email": [raw]}, {"email": [lower]}, {"localId": [uid]}):
        status, body = request(address, ":lookup", selector)
        assert status == 200, body
        result.append([(u["localId"] if u["localId"] != uid else "self", u.get("email"))
                       for u in body.get("users", [])])
    if mode == "Emulator":
        return result  # Rust does not implement query expressions in this profile.
    for spelling in (raw, lower):
        status, body = request(address, ":query", {"expression": [{"email": spelling}], "returnUserInfo": True})
        assert status == 200, body
        result.append((body["recordsCount"], sorted(u["email"] for u in body.get("userInfo", []))))
    return result


def trial(address, index, case):
    prefix = f"mail{index}-"
    raw, lower = (prefix + spelling + "@example.test" for spelling in PAIRS[case["Address"]])
    uid, other = prefix + "one", prefix + "two"
    row = {"localId": uid, "email": raw}
    write, action = case["Write"], case["Action"]
    if write == "Batch":
        status, body = request(address, ":batchCreate", {"users": [row]})
    elif write == "Admin":
        status, body = request(address, "", row)
    elif write == "Update":
        old = prefix + "K@old.test"
        status, body = request(address, ":batchCreate", {"users": [row | {"email": old}]})
        assert status == 200 and "error" not in body, body
        status, body = request(address, ":update", row)
        assert request(address, ":lookup", {"email": [old]})[1].get("users", []) == []
    else:
        payload = {"email": raw, "password": "fixture-password"}
        if write == "Upgrade":
            status, original = sign_up(address, {})
            assert status == 200, status
            payload["idToken"] = original["idToken"]
        status, body = sign_up(address, payload)
        assert status == 200, (case, status, body.get("error"))
        uid = body["localId"]
    assert status == 200 and "error" not in body, (case, status, body.get("error"))
    history = [body.get("email"), views(address, raw, lower, uid, case["Profile"])]
    if case["Address"] == "Distinct":
        history.append(request(address, ":lookup", {"email": [lower.replace("ß", "ss")]})[1].get("users", []))
    if action == "Sanity":
        rows = [{"localId": prefix + suffix, "email": email} for suffix, email in zip("ab", (raw, lower))]
        history.append(request(address, ":batchCreate", {"users": rows, "sanityCheck": True}))
    elif action.startswith("Share"):
        history.append(request(address, ":batchCreate", {"users": [{"localId": other, "email": raw}]}))
    history.append(views(address, raw, lower, uid, case["Profile"]))
    target = other if action == "ShareLast" else uid
    status, deleted = request(address, ":batchDelete", {"localIds": [target], "force": True})
    assert status == 200, deleted
    history.append(deleted)
    history.append(views(address, raw, lower, uid, case["Profile"]))
    history.append(request(address, ":batchCreate", {"users": [{"localId": prefix + "last", "email": lower}]}))
    history.append(views(address, raw, lower, uid, case["Profile"]))
    return history


def corpus(address):
    rng = random.Random(793)
    alphabet = "AΣİ𐐀Kßé\u0345\u0301.ⱥȺᎠﬀ母😃\u200d"
    names = ["İ" * 320, "K" * 320, "AΣ" + "\u0301" * 512 + "B", "ΑΣΣΣ", "Σ\u0345Σ"]
    names.extend("".join(rng.choices(alphabet, k=rng.randrange(1, 80))) for _ in range(64))
    users = [{"localId": f"r{i}", "email": f"{name}@r{i}.test"} for i, name in enumerate(names)]
    status, body = request(address, ":batchCreate", {"users": users})
    assert status == 200 and "error" not in body, body
    status, body = request(address, ":lookup", {"localId": [u["localId"] for u in users]})
    assert status == 200 and len(body["users"]) == len(users), status
    return sorted((u["localId"], u["email"]) for u in body["users"])


def run(folder, cases, mode, binary, reference, portctl):
    config = folder / "fireemu.json"
    profile(config, mode)
    source = folder / "input"
    (source / "auth_export").mkdir(parents=True, exist_ok=True)
    (source / "firebase-export-metadata.json").write_text(json.dumps({
        "version": "15.28.2", "auth": {"version": "15.28.2", "path": "auth_export"}}))
    (source / "auth_export/config.json").write_text("{}")
    raw, lower = "İKΣ@Example.test", "i\u0307kς@example.test"
    (source / "auth_export/accounts.json").write_text(json.dumps({
        "kind": "identitytoolkit#DownloadAccountResponse",
        "users": [{"localId": "file", "email": raw, "createdAt": "1700000000123", "validSince": "1700000000"}]}))
    with running(binary, reference, config, ["--import", str(source)], portctl) as address:
        result = {"import": views(address, raw, lower, "file", mode), "corpus": corpus(address)}
        for i, case in enumerate(cases):
            if case["Profile"] == mode:
                result[i] = trial(address, i, case)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    with (ROOT / "verification/pict/auth-email-case.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    errors = []
    with tempfile.TemporaryDirectory(prefix="auth-email-case-") as tmp:
        for mode in ("Emulator", "Strict", "Exact"):
            expected = run(Path(tmp), cases, mode, args.reference.resolve(), True, args.portctl)
            actual = run(Path(tmp), cases, mode, args.native.resolve(), False, args.portctl)
            for i in expected:
                if expected[i] != actual[i]:
                    assert len(expected[i]) == len(actual[i]), (mode, i)
                    for step, (left, right) in enumerate(zip(expected[i], actual[i])):
                        if left != right:
                            errors.append((mode, cases[i] if isinstance(i, int) else i, step,
                                           str(left)[:200], str(right)[:200]))
                            break
    for error in errors:
        print(error)
    assert not errors, f"{len(errors)} Auth email differences"
    print(f"{len(cases)} Auth email rows plus file imports and randomized corpora matched across three profiles")


if __name__ == "__main__":
    main()
