"""Compare Firebase one-shot media type inference with other upload paths."""

from contextlib import closing
import http.client
import json
import random
from urllib.parse import quote, urlsplit

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, JSON, compare

GENERIC = "application/octet-stream"
EXPLICIT = "image/png"
NAMES = {"txt": "a.txt", "binary": "a.bin", "upper": "f.TXT", "hidden": ".txt", "folderHidden": "d/.txt",
         "dotted": "..txt", "trailing": "s.txt/", "slashDot": "d.txt/.", "mixed": "dir/t.tXt", "tooShort": "txt",
         "noDot": "atxt", "unicode": "文字.txt", "middle": "t.txt/file"}


def upload(host, case, name):
    kind = case["Type"]
    declared = {"generic": GENERIC, "explicit": EXPLICIT, "uppercase": GENERIC.upper(),
                "named": GENERIC, "namedGeneric": EXPLICIT, "namedEmpty": EXPLICIT,
                "namedNull": EXPLICIT, "namedFalse": GENERIC, "absent": None}[kind]
    route = case["Route"]
    encoded = quote(name, safe="")
    path = f"{FIREBASE}?name={encoded}"
    headers = {"Content-Type": declared}
    payload = b"hello"
    if route == "gcs":
        path = f"/upload{GCS}?uploadType=media&name={encoded}"
    elif route == "resumable":
        start = {**JSON, "x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"}
        code, reply, data = request(host, "POST", path, json.dumps({"contentType": declared}).encode(), start)
        if name.endswith("/"):
            assert code == 400, (case, data)
            return code, data
        assert code == 200, (case, data)
        uri = urlsplit(reply["x-goog-upload-url"])
        path = f"{uri.path}?{uri.query}"
        headers = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "upload, finalize",
                   "x-goog-upload-offset": "0"}
    elif route == "multipart":
        metadata = {"name": name}
        if kind.startswith("named"):
            metadata["contentType"] = {"named": EXPLICIT, "namedGeneric": GENERIC, "namedEmpty": "",
                                       "namedNull": None, "namedFalse": False}[kind]
        headers = {"Content-Type": "multipart/related; boundary=TypeBoundary", "x-goog-upload-protocol": "multipart"}
        payload = ("--TypeBoundary\r\nContent-Type: application/json\r\n\r\n" + json.dumps(metadata) +
                   f"\r\n--TypeBoundary\r\nContent-Type: {declared}\r\n\r\nhello\r\n--TypeBoundary--\r\n").encode()
    if declared is None:
        # The shared helper always sends a default content type.
        host.request("POST", path, payload, {"Authorization": "Bearer owner"})
        with host.getresponse() as response:
            status, data = response.status, response.read()
    else:
        status, _, data = request(host, "POST", path, payload, headers)
    if name.endswith("/") and route != "gcs":
        assert status == 400, (case, data)
        return status, data
    assert status == 200, (case, name, status, data)
    stored = f"{GCS}/{encoded}"
    code, _, metadata = request(host, "GET", stored)
    assert code == 200, (case, name, code, metadata)
    media_code, media_headers, media = request(host, "GET", stored + "?alt=media")
    assert media_code == 200 and media == b"hello", (case, media_code, media)
    observed = [json.loads(data)["contentType"], json.loads(metadata)["contentType"], media_headers.get("content-type")]
    if kind == "namedEmpty":
        for path in (stored, f"{FIREBASE}/{encoded}"):
            status, _, found = request(host, "GET", path)
            assert status == 200, (case, found)
            observed.append(json.loads(found)["contentType"])
            for extra in ({}, {"Range": "bytes=1-3"}):
                code, head, blob = request(host, "GET", path + "?alt=media", headers=extra)
                assert (code, blob) == ((206, b"ell") if extra else (200, b"hello"))
                observed.append(head.get("content-type"))
        for patch in (b'{"cacheControl":"private"}', b'{"contentType":"image/png"}'):
            code, _, updated = request(host, "PATCH", stored, patch, JSON)
            assert code == 200, (case, updated)
            observed.append(json.loads(updated)["contentType"])
            observed.append(request(host, "GET", stored + "?alt=media")[1].get("content-type"))
    return observed


def check_rules(host, profile):
    rules = ("rules_version = '2'; service firebase.storage { match /b/{bucket}/o { match /{path=**} { "
             "allow write: if request.resource.contentType == 'text/plain'; } } }")
    payload = json.dumps({"rules": {"files": [{"name": "rules", "content": rules}]}}).encode()
    assert request(host, "PUT", "/internal/setRules", payload, JSON)[0] == 200
    for name, declared, allowed in (("rule.txt", GENERIC, profile == "strict"), ("rule.bin", GENERIC, False),
                                    ("explicit.txt", EXPLICIT, False), ("explicit.bin", "text/plain", True)):
        connection = http.client.HTTPConnection(host, timeout=5)
        try:
            connection.request("POST", f"{FIREBASE}?name={name}", b"hello", {"Content-Type": declared})
            response = connection.getresponse()
            response.read()
            assert response.status == (200 if allowed else 403), (name, profile, response.status)
        finally:
            connection.close()
        status, _, data = request(host, "GET", f"{GCS}/{name}")
        assert status == (200 if allowed else 404)
        if allowed:
            assert json.loads(data)["contentType"] == "text/plain"
            assert request(host, "GET", f"{GCS}/{name}?alt=media")[2] == b"hello"


def exercise(host, index, case):
    if index == 0:
        check_rules(host, case["Profile"])
    with closing(http.client.HTTPConnection(host, timeout=5)) as connection:
        return run_uploads(connection, index, case)


def run_uploads(host, index, case):
    if case["Name"] == "near":
        return [upload(host, case, name) for name in ("a.zxt", "a.tzt", "a.txz", "s.txt..", "a.txt/x", "a", "ab")]
    if case["Name"] != "random":
        return upload(host, case, NAMES[case["Name"]])
    rng = random.Random(index + 87)
    return [upload(host, case, "file" + str(i) + rng.choice((".", ".txt/", "/.", "_")) + rng.choice(("txt", "TxT", "TX", "txt.")))
            for i in range(8)]


if __name__ == "__main__":
    compare("storage-upload-type", exercise)
