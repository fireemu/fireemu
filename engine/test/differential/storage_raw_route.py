"""Compare raw Storage route literals and decoded captures. Usage: storage_raw_route.py NATIVE_CLI REFERENCE_CLI."""

import csv
import http.client
import json
from pathlib import Path
import sys

from storage_metadata_blank import observe


# Braces distinguish captures from literals. The reference has no batch, no emulator bucket collection and a bare 501.
ROUTES = [
    "v0", "v0/b/{bucket}/o", "v0/b/{bucket}/o/{name}", "b", "storage/v1/b",
    "upload/storage/v1/b/{bucket}/o", "download/storage/v1/b/{bucket}/o/{name}",
    "batch", "batch/storage/v1", "{bucket}/{name}", "{bucket}",
]
for prefix in ("b/{bucket}", "storage/v1/b/{bucket}"):
    ROUTES.extend(prefix + suffix for suffix in (
        "", "/o", "/o/{name}", "/o/{name}/acl", "/o/{name}/acl/{entity}",
        "/o/{name}/copyTo/b/{bucket}/o/{name}", "/o/{name}/rewriteTo/b/{bucket}/o/{name}",
    ))


def paths(encoding):
    captures = dict(bucket="x", name="item", entity="allUsers")
    if encoding == "names":
        captures.update(bucket="%78", name="a%2Fb%252Fc", entity="%61llUsers")
    for route in ROUTES:
        if encoding in ("plain", "names"):
            yield "/" + route.format(**captures)
            continue
        parts = route.split("/")
        for i, word in enumerate(parts):
            if word.startswith("{"):
                continue
            escaped = "".join(f"%{ord(c):02X}" for c in word)
            value = {"upper": escaped, "lower": escaped.lower(), "slash": word + "%2F",
                     "double": escaped.replace("%", "%25")}[encoding]
            yield "/" + "/".join(parts[:i] + [value] + parts[i + 1:]).format(**captures)


def collect(binary, reference, profile, cases):
    connection = None

    def exercise(host, index, case):
        nonlocal connection
        if connection is None:
            connection = http.client.HTTPConnection(host, timeout=5)
        connection.request(*case, body=b"")
        response = connection.getresponse()
        return signature(host, response.status, response.getheader("Content-Type", ""), response.read())

    try:
        return observe(binary, reference, profile, cases, exercise)
    finally:
        if connection:
            connection.close()


def signature(host, status, content_type, body):
    if status == 200 and content_type.startswith("application/json"):
        # Preserve link paths, capture values and field presence across independent servers.
        def stable(fields):
            for key in ("timeCreated", "updated", "timeFinalized", "timeStorageClassUpdated",
                        "downloadTokens", "firebaseStorageDownloadTokens"):
                if fields.get(key):
                    fields[key] = "<dynamic>"
            return fields

        body = json.loads(body.replace(host.encode(), b"localhost"), object_hook=stable)
    return status, content_type, body


def extended(profile, case, expected, actual):
    """Whether this build answers a route on purpose that the reference does not have."""
    path = case[1]
    if expected[0] == actual[0] == 501:
        return b"Unsupported Storage operation" in actual[2]
    if case[0] == "POST" and path == "/batch/storage/v1":
        return expected[0] == 501 and actual[0] == 400
    return profile == "emulator" and path == "/storage/v1/b" and actual[0] in (200, 400)


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:]]
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage_raw_route.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    total = differences = 0
    for profile in ("emulator", "strict"):
        cases = list(dict.fromkeys((row["Method"], path) for row in rows if row["Profile"] == profile
                                   for path in paths(row["Encoding"])))
        expected = collect(rust, True, profile, cases)
        actual = collect(native, False, profile, cases)
        total += len(cases)
        for case, left, right in zip(cases, expected, actual):
            if left != right and not extended(profile, case, left, right):
                differences += 1
                if differences <= 10:
                    print(profile, case, left[:2], right[:2], file=sys.stderr)
    print(f"storage_raw_route: {differences} differences in {total} cases")
    return int(bool(differences))


if __name__ == "__main__":
    sys.exit(main())
