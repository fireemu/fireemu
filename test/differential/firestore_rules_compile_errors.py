"""Compare positioned Firestore rules compile errors and failed replacement over HTTP."""
import argparse
import csv
import http.client
import json
from contextlib import closing
from pathlib import Path

from firestore_create_collection_id import DOCS, PROJECT
from firestore_webchannel_document import daemon

PREFIX = "service cloud.firestore { match /databases/{d}/documents { match /{x=**} { "
SUFFIX = " } } }"
SOURCES = {
    "Missing": PREFIX + "allow read: if ;" + SUFFIX,
    "Trivia": PREFIX + "allow read: if /* keep looking */\n   ;" + SUFFIX,
    "Nested": PREFIX + "allow read: if (\n\t;" + SUFFIX,
    "Other": PREFIX + "allow read: if )" + SUFFIX,
    "Valid": PREFIX + 'allow read: if "if ;" == "if ;";' + SUFFIX,
}
DENY = PREFIX + "allow read: if false;" + SUFFIX
DIAGNOSTIC = 'expected expression, found `;`'


def request(host, method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    with closing(http.client.HTTPConnection(host, timeout=10)) as connection:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read())


def load(host, path, token, source):
    payload = json.dumps({"rules": {"files": [{"name": "firestore.rules", "content": source}]}})
    return request(host, "PUT", path, payload, token)


def exercise(ready, row):
    host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
    token = ready["controlToken"]
    route = f"/emulator/v1/projects/{PROJECT}"
    docs = DOCS
    if row["Database"] == "Named":
        route += "/databases/other"
        docs = docs.replace("(default)", "other")
    route += ":securityRules"
    path = docs + "/test/missing"
    assert load(host, route, token, DENY) == (200, {})
    before, _ = request(host, "GET", path)
    assert before == 403, (row, before)

    kind = row["Source"]
    status, payload = load(host, route, token, SOURCES[kind])
    after, _ = request(host, "GET", path)
    if kind == "Valid":
        assert (status, payload, after) == (200, {}, 404), (row, status, payload, after)
        return status, payload, after
    assert status == 400 and after == 403, (row, status, payload, after)
    assert isinstance(payload, dict) and payload["error"]["code"] == 400, payload
    assert payload["error"]["status"] == "INVALID_ARGUMENT", payload
    if kind == "Other":
        assert DIAGNOSTIC not in payload["error"]["message"], payload
        return status, payload["error"]["status"], after
    return status, payload, after


def collect(binary, profile, reference, rows):
    with daemon(binary, profile, reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        status, reply = request(host, "POST", f"/v1/projects/{PROJECT}/databases?databaseId=other",
                                '{"locationId":"nam5","type":"FIRESTORE_NATIVE"}', "owner")
        assert status == 200, (status, reply)
        if not reference:
            token = ready["controlToken"]
            for database in ("", "/databases/other"):
                route = f"/emulator/v1/projects/{PROJECT}{database}:securityRules"
                source = SOURCES["Missing"]
                for body in (source, json.dumps({"source": source})):
                    status, reply = request(host, "PUT", route, body, token)
                    assert status == 400, (status, reply)
                    assert reply["error"]["message"] == "Failed to compile security rules", reply
        return [exercise(ready, row) for row in rows]


def compare(native, reference, rows):
    differences = []
    for profile in ("emulator", "strict"):
        cases = [row for row in rows if row["Profile"] == profile]
        expected = collect(reference, profile, True, cases)
        actual = collect(native, profile, False, cases)
        for row, want, have in zip(cases, expected, actual):
            if row["Source"] == "Missing":
                assert want[1]["error"]["message"] == f"Error compiling rules:\nL1:91 {DIAGNOSTIC}", want
            if want != have:
                differences.append((row, want, have))
    for mismatch in differences:
        print(json.dumps(mismatch, ensure_ascii=False))
    assert not differences, f"{len(differences)} of {len(rows)} Firestore rules rows differ"
    print(f"{len(rows)} Firestore rules compile and replacement rows match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rules-compile-errors.tsv"
    with table.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    compare(args.native.resolve(), args.reference.resolve(), rows)


if __name__ == "__main__":
    main()
