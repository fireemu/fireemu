"""Compare CreateDocument collection IDs and their error precedence over public REST."""
import argparse
import csv
import http.client
import json
import pathlib
import subprocess
import tempfile
import time
from contextlib import contextmanager

PROJECT = "demo-firestore-probe"
RESOURCE = f"projects/{PROJECT}/databases/(default)/documents"
DOCS = "/v1/" + RESOURCE
BODY = {"fields": {"v": {"integerValue": "1"}}}
STAMP = "2026-02-01T08:00:00Z"
ENCODED_SLASH = "bad%2Finside"
SHAPES = {
    "Recorded": ENCODED_SLASH,
    "Lowercase": "a+%C3%A9%2fb",
    "Subcollection": "parent/existing/" + ENCODED_SLASH,
    "EarlierSlash": "parent%2Fother/existing/" + ENCODED_SLASH,
    "DocumentPath": "parent/" + ENCODED_SLASH,
    "CustomAction": ENCODED_SLASH + ":runQuery",
}


@contextmanager
def server(binary, profile, reference):
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp, "ready")
        config = pathlib.Path(tmp, "config.json")
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": STAMP}}))
        args = [binary, "up", "--only", "firestore", "--project", PROJECT, "--http-port", "0",
                "--firestore-port", "0", "--ready-file", ready, "--owner-stdin", "--config", config]
        if reference:
            args += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(binary)
                time.sleep(.02)
            yield json.loads(ready.read_text())["environment"]["FIRESTORE_EMULATOR_HOST"]
        finally:
            child.stdin.close()
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def request(host, method, path, body=None):
    conn = http.client.HTTPConnection(host, timeout=10)
    try:
        raw = json.dumps(body).encode() if body is not None else None
        conn.request(method, path, raw, {"Content-Type": "application/json", "Authorization": "Bearer owner"})
        response = conn.getresponse()
        data = response.read()
        try:
            return response.status, json.loads(data)
        except ValueError:
            return response.status, data.decode()
    finally:
        conn.close()


def exercise(binary, profile, reference, rows):
    out = {}
    with server(binary, profile, reference) as host:
        for row in rows:
            if row["Profile"].lower() != profile:
                continue
            shape, inputs = row["Path"], row["Inputs"]
            suffix = SHAPES[shape]
            query = "?documentId=x" + ("&collectionId=other" if inputs == "BoundQuery" else "")
            body = {"fields": {"v": {"integerValue": "wrong"}}} if inputs == "BadField" else BODY
            out[shape, inputs] = request(host, "POST", f"{DOCS}/{suffix}{query}", body)

        if profile == "strict":
            out["R10 readback"] = request(host, "POST", DOCS + ":batchGet", {
                "documents": [RESOURCE + "/bad/inside/x"]})
        out["two encoded slashes"] = request(host, "POST", DOCS + "/bad%2Finside%2Fleaf?documentId=x", BODY)
        out["split path remains absent"] = request(host, "GET", DOCS + "/bad/inside/leaf/x")
        # A rejected path must not publish a collection even when the request body was valid.
        out["after refusals"] = request(host, "POST", DOCS + ":listCollectionIds", {})
        for label, encoded in [("ordinary", "items"), ("escaped slash text", "bad%252Finside"),
                               ("UTF-8", "%C3%A9"), ("plus", "a+b"), ("maximum", "a" * 1500)]:
            out[label] = request(host, "POST", f"{DOCS}/{encoded}?documentId=x", BODY)
            out[label, "readback"] = request(host, "GET", f"{DOCS}/{encoded}/x")
        invalid_ids = [("above maximum", "a" * 1501), ("dot", "%2E"), ("dot dot", "%2E%2E"),
                       ("reserved", "__name__"), ("control after UTF-8", "%C3%A9%1Fxx")]
        for label, encoded in invalid_ids:
            out[label] = request(host, "POST", f"{DOCS}/{encoded}?documentId=x", BODY)
        if profile == "strict":
            absent = DOCS.replace("(default)", "absent")
            out["reserved before missing database"] = request(host, "POST", absent + "/__name__?documentId=x", BODY)
            out["valid collection in missing database"] = request(host, "POST", absent + "/items?documentId=x", BODY)
        out["body before reserved collection"] = request(host, "POST", DOCS + "/__name__?documentId=x",
                                                         {"fields": {"v": {"integerValue": "wrong"}}})
        out["ignore query collection ID"] = request(host, "POST", DOCS + "/fromPath?collectionId=fromQuery&documentId=x", BODY)
        for size in (8192, 8193):
            encoded = "a" * (size - 3) + "%2F"
            out["raw encoded length", size] = request(host, "POST", f"{DOCS}/{encoded}?documentId=x", BODY)
        out["GET slash"] = request(host, "GET", f"{DOCS}/{ENCODED_SLASH}")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/create-collection-id.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    for profile in ("emulator", "strict"):
        expected = exercise(args.reference.resolve(), profile, True, rows)
        r10 = expected["Recorded", "Document"]
        assert r10[0] == 400 and r10[1]["error"]["status"] == "INVALID_ARGUMENT", r10
        assert r10[1]["error"]["message"] == 'Collection id "bad/inside" is invalid because it contains "/".', r10
        if profile == "strict":
            assert expected["reserved before missing database"][0] == 400
            assert expected["valid collection in missing database"][0] == 404
            document = RESOURCE + "/bad/inside/x"
            assert expected["R10 readback"] == (400, [{"error": {
                "code": 400, "status": "INVALID_ARGUMENT",
                "message": f'Document name "{document}" lacks "/" at index 72.'
            }}])
        assert expected["after refusals"] == (200, {}), expected["after refusals"]
        assert expected["split path remains absent"][0] == 404
        assert expected["ignore query collection ID"][1]["name"] == RESOURCE + "/fromPath/x"
        assert expected["ordinary"][0] == 200 and expected["ordinary"] == expected["ordinary", "readback"]
        actual = exercise(args.native.resolve(), profile, False, rows)
        differences = [(key, repr(expected[key])[:300], repr(actual[key])[:300])
                       for key in expected if actual[key] != expected[key]]
        assert not differences, (profile, differences)
        print(f"{profile}: {len(expected)} CreateDocument requests and readbacks match")


if __name__ == "__main__":
    main()
