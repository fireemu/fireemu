"""Check the order of attribute diagnostics and the state visible after each account request."""

import argparse
import csv
import json
from pathlib import Path
import tempfile

from auth_attributes_text import exercise
from cli_auth_file_roundtrip import ROOT

TEXT = {
    "Overflow": '1e400',
    "DeepOk": '{"k":' + '[' * 63 + '1' + ']' * 63 + '}',
    "Deep": '{"k":' + '[' * 64 + '1' + ']' * 64 + '}',
    "Depth127": '[' * 127 + '1' + ']' * 127,
    "Depth128": '[' * 128 + '1' + ']' * 128,
    "Valid": ' { "new" : 2 } ',
    "EmptyName": '{"":1}',
    "ObjectOverflow": '{"amount":1e400}',
    "NotObject": "[]",
    "Oversize": '{"k":"' + "a" * 993 + '"}',
    "NegativeZero": "-0",
    "Large": "18446744073709551615",
    "Type": 3,
    "Fraction": "1.25",
    "Null": None,
}


def observe(client, case, uid):
    update = case["Route"] == "Update"
    condition = case["Condition"]
    if condition == "LongId":
        uid += "x" * 130
    other = "owner-" + uid[:10]
    address = f"{other}@example.test"
    initial = [{"localId": other, "email": address}]
    if (update and condition != "LongId") or condition == "Duplicate":
        initial.append({"localId": uid, "customAttributes": ' { "initial": 1 } '})
    status, response = client.request(":batchCreate", {"users": initial})
    assert status == 200 and not response.get("error"), (case, status, response)
    row = {"localId": uid}
    if case["Attributes"] != "Absent":
        row["customAttributes"] = TEXT[case["Attributes"]]
    if condition == "ExistingEmail":
        row["email"] = address
    elif condition == "InvalidPhone":
        row["phoneNumber"] = "not-a-number"
    elif update and condition == "Duplicate":
        row["displayName"] = "Edit"
    if update:
        status, result = client.request(":update", row)
    else:
        status, result = client.request(":batchCreate", {"users": [row]})
    code, account = client.request(":lookup", {"localId": [uid]})
    summary = [{k: user[k] for k in ("localId", "displayName", "email", "customAttributes") if k in user}
               for user in account.get("users", [])]
    return status, result.get("error"), code, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    name = "auth-attribute-precedence" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / name).open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="auth-attribute-priority-") as tmp:
        rust = exercise(Path(tmp) / "rust", args.reference.resolve(), True, rows, observe)
        native = exercise(Path(tmp) / "native", args.native.resolve(), False, rows, observe)
    # Gson keeps a number that is out of range as its text and names it. fireemu answers its general refusal.
    general, named = "customAttributes must be a JSON object", "Not a JSON Object: 1e400"
    differences, known = [], 0
    for i, row in enumerate(rows):
        left, right = rust[i], native[i]
        if left == right:
            continue
        if (row["Attributes"] == "Overflow" and general in json.dumps(left)
                and json.loads(json.dumps(left).replace(general, named)) == json.loads(json.dumps(right))):
            known += 1
        else:
            differences.append((row, left, right))
    for difference in differences:
        print(difference)
    assert not differences, f"{len(differences)} of {len(rows)} attribute precedence cases differ"
    # A long uid and an invalid phone number are refused before the attributes are read.
    expected = sum(row["Attributes"] == "Overflow" and row["Condition"] not in ("LongId", "InvalidPhone") for row in rows)
    assert known == expected, f"{known} known Gson number differences, expected {expected}"
    print(f"{len(rows)} attribute precedence cases, {known} known Gson number differences, 0 unexplained")


if __name__ == "__main__":
    main()
