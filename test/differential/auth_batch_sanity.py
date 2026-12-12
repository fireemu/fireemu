"""Compare Auth batchCreate duplicate precedence and visible account changes with Rust."""

import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import tempfile

from cli_auth_exact_sidecar import profile
from cli_auth_file_roundtrip import ROOT, request, running


def trial(address, index, case):
    prefix = f"case{index}"
    first, second = {"localId": prefix + "-one"}, {"localId": prefix + "-two"}
    email = f"{prefix}@example.test"
    previous = {"localId": prefix + "-old", "email": f"old-{email}"}
    status, body = request(address, ":batchCreate", {"users": [previous]})
    assert status == 200 and not body.get("error"), body
    rows = [first, second]
    key = case["Keys"]
    if key in ("Email", "Combined", "Fold", "EmptyEmail", "EmailOrder"):
        first["email"] = "" if key == "EmptyEmail" else email
        second["email"] = email.upper() if key == "Fold" else first["email"]
        if key == "EmailOrder":
            rows = [{"localId": prefix + "-a", "email": "z" + email}, first,
                    {"localId": prefix + "-b", "email": "z" + email}, second]
    if key in ("Provider", "Nested", "ProviderOrder", "Delimiter", "Combined"):
        provider = {"providerId": "google.com", "rawId": prefix}
        first["providerUserInfo"] = [provider]
        second["providerUserInfo"] = [provider]
        if key == "Nested":
            first["providerUserInfo"].append(provider)
            del second["providerUserInfo"]
        if key == "Delimiter":
            provider["providerId"] += ":extra"
            second["providerUserInfo"] = [{"providerId": "google.com", "rawId": "extra:" + prefix}]
        if key == "ProviderOrder":
            other = {"providerId": "z", "rawId": prefix}
            first["providerUserInfo"].insert(0, other)
            second["providerUserInfo"].insert(0, other)
    if key in ("Id", "Combined", "LongId"):
        if key == "LongId":
            first["localId"] += "-" * 129
        second["localId"] = first["localId"]
    if key in ("EmptyId", "NonString"):
        del first["localId"]
        second["localId"] = 42 if key == "NonString" else None
    if key == "Existing":
        second["email"] = previous["email"]
    if case["Decode"] == "BadTime":
        first["createdAt"] = "invalid"
    marker = prefix + "-marker"
    users = [{"localId": marker}] + rows
    payload = {"users": users}
    if case["Sanity"] != "Absent":
        payload["sanityCheck"] = {"Enabled": True, "Disabled": False, "Text": "true"}[case["Sanity"]]
    if case["Overwrite"] != "Absent":
        payload["allowOverwrite"] = {"Allowed": True, "Denied": False, "Invalid": 1}[case["Overwrite"]]
    if case["Overwrite"] == "Allowed" and key != "Existing":
        users.insert(0, {"localId": previous["localId"], "email": "replaced-" + email})
    status, body = request(address, ":batchCreate", payload)
    assert status in (200, 400), (case, status, body)
    ids = {previous["localId"]} | {row["localId"] for row in users if isinstance(row.get("localId"), str)}
    lookup, result = request(address, ":lookup", {"localId": sorted(ids)})
    assert lookup == 200, result
    found = {item["localId"]: item.get("email") for item in result["users"]}
    if status == 400:
        assert found == {previous["localId"]: previous["email"]}, (case, found)
    else:
        assert marker in found, (case, found)
    return status, body, found


def field_trial(address, index, case):
    uid = f"field-{index}"
    provider = {"providerId": "google.com", "rawId": uid}
    values = {"Null": None, "Bool": False, "Number": 4, "Nul": "a\0b", "Del": "a\x7fb", "C1": "a\x9fb", "Text": "value"}
    provider[case["Field"]] = values[case["Value"]]
    if case["Context"] == "Reserved":
        provider["providerId"] = "phone"
    providers = [provider] * (2 if case["Context"] == "Repeated" else 1)
    row = {"localId": uid, "providerUserInfo": providers}
    if case["Context"] == "WrongTime":
        row["lastLoginAt"] = "invalid"
    marker = uid + "-marker"
    status, body = request(address, ":batchCreate", {"sanityCheck": True, "users": [{"localId": marker}, row]})
    assert status in (200, 400), (case, status, body)
    lookup, result = request(address, ":lookup", {"localId": [marker, uid]})
    assert lookup == 200, result
    found = sorted(user["localId"] for user in result.get("users", []))
    assert (marker in found) == (status == 200), (case, found)
    return status, body, found


def owner_trial(address, index, case):
    prefix = f"owner-{index}-"
    ids = [prefix + suffix for suffix in "abc"]
    order = {"Ascending": ids, "Descending": ids[::-1], "Middle": [ids[1], ids[0], ids[2]]}[case["Order"]]
    raw = {"Simple": "x", "Path": "x/y%2F", "Colon": "a:b"}[case["Value"]]
    identity = {"providerId": "google.com", "rawId": prefix + raw}
    users = [{"localId": uid, "providerUserInfo": [identity]} for uid in order]
    status, body = request(address, ":batchCreate", {"sanityCheck": case["Check"] == "Enabled", "users": users})
    history = [(status, body)]
    assert status in (200, 400), history
    action = case["Action"]
    targets = ids if action == "DeleteAll" else [ids[1] if action == "DeleteMiddle" else ids[0]]

    def inspect():
        for selector in ({"federatedUserId": [identity]}, {"localId": ids}):
            code, result = request(address, ":lookup", selector)
            assert code == 200, (case, selector, result)
            history.append(sorted(user["localId"] for user in result.get("users", [])))

    inspect()
    if status == 200:
        for uid in targets:
            if action.startswith("Delete"):
                response = request(address, ":batchDelete", {"localIds": [uid], "force": True})
            else:
                user = {"localId": uid}
                if action == "Refresh":
                    user["providerUserInfo"] = [identity]
                response = request(address, ":batchCreate", {"allowOverwrite": True, "users": [user]})
            assert response[0] == 200, (case, response)
            history.append(response)
            inspect()
    return history


def email_trial(address, index, case):
    prefix = f"mail-{index}-"
    first, second = prefix + "z", prefix + "a"
    suffix = "@example.test"
    width = {"Basic": 32, "At320": 320, "At321": 321, "Long": 1024, "Utf8": 319}[case["Address"]]
    email = prefix.ljust(width - (0 if case["Address"] == "Utf8" else len(suffix)), "x")
    email += ("é" if case["Address"] == "Utf8" else "") + suffix
    alternate = "M" + email[1:]
    history = []

    def add(uid, spelling):
        response = request(address, ":batchCreate", {"allowOverwrite": True, "users": [{"localId": uid, "email": spelling}]})
        assert response[0] == 200, response
        history.append(response)

    def inspect():
        for query in ({"email": [email]}, {"localId": [second], "email": [alternate, email]}):
            status, result = request(address, ":lookup", query)
            assert status == 200, result
            history.append([(user["localId"], user.get("email")) for user in result.get("users", [])])

    add(first, email)
    add(second, alternate)
    inspect()
    if case["Profile"] == "Emulator":
        add(prefix + "duplicate", email)
    action = case["Action"]
    if action.startswith("Delete"):
        targets = [first, second] if action == "DeleteBoth" else [second if action == "DeleteLast" else first]
        for uid in targets:
            response = request(address, ":batchDelete", {"localIds": [uid], "force": True})
            assert response[0] == 200, response
            history.append(response)
            inspect()
    else:
        add(first, alternate if action == "Refresh" else prefix + "moved" + suffix)
        inspect()
    add(prefix + "last", email)
    inspect()
    return history


def profile_trial(address, index, case):
    prefix = f"profile-{index}"
    prior = case["Prior"]
    uid = prefix + "-target"
    email = prefix + "@example.test"
    previous = {"localId": uid if prior == "UidTaken" else prefix + "-old", "displayName": "Old",
                "email": email if prior == "EmailTaken" else "old-" + email}
    status, body = request(address, ":batchCreate", {"users": [previous]})
    assert status == 200 and not body.get("error"), body
    row = {"localId": uid, "email": email}
    member, value = case["Member"], case["Value"]
    if value == "Absent":
        row.pop(member, None)
    elif value == "Number":
        row[member] = 7
    elif value in ("Empty", "Null"):
        row[member] = "" if value == "Empty" else None
    else:
        suffix = "@example.test" if member == "email" else ""
        if value.startswith("At"):
            text = prefix.ljust(int(value[2:]) - len(suffix), "x")
        else:
            text = prefix + {"Text": "-name", "Nul": "\0name", "Del": "\x7fname", "C1": "\x9fname", "Space": " name"}[value]
        row[member] = text + suffix
    marker = {"localId": prefix + "-marker"}
    rows = [marker, row]
    if prior == "BadProvider":
        row["providerUserInfo"] = [{"providerId": "google.com"}]
    if prior == "BadTime":
        row["lastLoginAt"] = "invalid"
    if prior == "Preflight":
        marker["email"] = "same-" + email
        rows.append({"localId": prefix + "-second", "email": marker["email"]})
    status, body = request(address, ":batchCreate", {"users": rows, "sanityCheck": True})
    assert status in (200, 400), (case, status, body)
    ids = {item["localId"] for item in [previous] + rows if isinstance(item.get("localId"), str)}
    lookup, result = request(address, ":lookup", {"localId": sorted(ids)})
    assert lookup == 200, result
    found = {user["localId"]: {key: user[key] for key in ("email", "displayName", "photoUrl") if key in user}
             for user in result.get("users", [])}
    assert (marker["localId"] in found) == (status == 200), (case, found)
    return status, body, found


def bulk(address, size):
    ids = [f"bulk-{size}-{i}" for i in range(size)]
    status, body = request(address, ":batchCreate", {"users": [{"localId": uid} for uid in ids]})
    lookup, result = request(address, ":lookup", {"localId": [ids[0], ids[-1]]})
    assert lookup == 200
    return status, body, sorted(row["localId"] for row in result.get("users", []))


def check(engine, reference, config, cases, portctl, boundaries):
    with running(engine, reference, config, ["--storage-port", "0"], portctl) as address:
        result = []
        for index, case in enumerate(cases):
            if "Member" in case:
                run = profile_trial
            elif "Address" in case:
                run = email_trial
            elif "Field" in case:
                run = field_trial
            elif "Action" in case:
                run = owner_trial
            else:
                run = trial
            result.append(run(address, index, case))
        result.extend(bulk(address, size) for size in boundaries)
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--native", type=Path, default=ROOT / "build/femu_cli")
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    groups = defaultdict(list)
    with (ROOT / "verification/pict/auth-batch-sanity.tsv").open() as table:
        for row in csv.DictReader(table, delimiter="\t"):
            groups[row["Profile"], row["DuplicateEmails"]].append(row)
    for suffix in ("owners", "fields", "emails", "profiles"):
        with (ROOT / f"verification/pict/auth-batch-sanity-{suffix}.tsv").open() as table:
            for row in csv.DictReader(table, delimiter="\t"):
                groups[row["Profile"], row.get("DuplicateEmails", "No")].append(row)
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp) / "config.json"
        for (mode, duplicate), cases in groups.items():
            profile(config, mode)
            document = json.loads(config.read_text())
            document["auth"] = {"signIn": {"allowDuplicateEmails": duplicate == "Yes"}}
            config.write_text(json.dumps(document))
            sizes = [1000, 1001] if (mode, duplicate) == ("Emulator", "No") else []
            expected = check(args.reference.resolve(), True, config, cases, args.portctl, sizes)
            result = check(args.native.resolve(), False, config, cases, args.portctl, sizes)
            assert len(expected) == len(result) == len(cases) + len(sizes)
            for case, left, right in zip(cases + sizes, expected, result):
                if left != right:
                    failures.append((case, left, right))
    for failure in failures:
        print(failure)
    assert not failures, f"{len(failures)} Auth batch duplicate mismatches"
    print(f"{sum(map(len, groups.values()))} Auth batch duplicate cases and two bulk boundaries matched")


if __name__ == "__main__":
    main()
