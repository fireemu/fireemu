"""Compare Firebase one-shot media type inference with other upload paths."""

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
         "noDot": "atxt", "unicode": "文字.txt", "middle": "t.txt/file", "near": "a.txz"}


def upload(host, case, name):
    kind = case["Type"]
    declared = {"generic": GENERIC, "explicit": EXPLICIT, "uppercase": GENERIC.upper(),
                "named": GENERIC, "namedGeneric": EXPLICIT, "absent": None}[kind]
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
        if kind in ("named", "namedGeneric"):
            metadata["contentType"] = EXPLICIT if kind == "named" else GENERIC
        headers = {"Content-Type": "multipart/related; boundary=TypeBoundary", "x-goog-upload-protocol": "multipart"}
        payload = ("--TypeBoundary\r\nContent-Type: application/json\r\n\r\n" + json.dumps(metadata) +
                   f"\r\n--TypeBoundary\r\nContent-Type: {declared}\r\n\r\nhello\r\n--TypeBoundary--\r\n").encode()
    if declared is None:
        # The shared helper always sends a default content type.
        connection = http.client.HTTPConnection(host, timeout=5)
        try:
            connection.request("POST", path, payload, {"Authorization": "Bearer owner"})
            response = connection.getresponse()
            status, data = response.status, response.read()
        finally:
            connection.close()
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
    return json.loads(data)["contentType"], json.loads(metadata)["contentType"], media_headers.get("content-type")


def exercise(host, index, case):
    if case["Name"] != "random":
        return upload(host, case, NAMES[case["Name"]])
    rng = random.Random(index + 87)
    return [upload(host, case, "file" + str(i) + rng.choice((".", ".txt/", "/.", "_")) + rng.choice(("txt", "TxT", "TX", "txt.")))
            for i in range(8)]


if __name__ == "__main__":
    compare("storage-upload-type", exercise)
