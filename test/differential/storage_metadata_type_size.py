"""Compare Storage object types declared in JSON independently of upload headers."""

import json
import random
from urllib.parse import urlsplit

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, JSON, compare
from storage_max_object_bytes import BUCKET


def fields(index, kind):
    if kind == "absent":
        return {}
    if kind == "null":
        return {"contentType": None}
    if kind == "control":
        return {"contentType": "text/" + "a" * 251 + "\u001f"}
    length = {"empty": 0, "one": 1, "atLimit": 255, "aboveLimit": 256, "next": 257, "long": 4096,
              "random": random.Random(index + 55).randrange(258, 2049)}[kind]
    return {"contentType": "x" * length if length < 5 else "text/" + "a" * (length - 5)}


def write(host, name, route, document):
    firebase = route.startswith("fb")
    target = f"{FIREBASE if firebase else GCS}/{name}"
    body = json.dumps(document).encode()
    if route.endswith("Multipart"):
        path = f"/upload{GCS}?uploadType=multipart&name={name}"
        headers = {"Content-Type": "multipart/related; boundary=MetaType"}
        if firebase:
            path = f"{FIREBASE}?name={name}"
            headers["x-goog-upload-protocol"] = "multipart"
        payload = (b"--MetaType\r\nContent-Type: application/json\r\n\r\n" + body +
                   b"\r\n--MetaType\r\nContent-Type: image/jpeg\r\n\r\nafter\r\n--MetaType--\r\n")
        return request(host, "POST", path, payload, headers)
    if route.endswith("Resumable"):
        path = f"{FIREBASE}?name={name}" if firebase else f"/upload{GCS}?uploadType=resumable&name={name}"
        headers = {**JSON, "x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"} if firebase else JSON
        code, reply, data = request(host, "POST", path, body, headers)
        if code != 200:
            return code, reply, data
        uri = urlsplit(reply["x-goog-upload-url" if firebase else "Location"])
        command = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "upload, finalize",
                   "x-goog-upload-offset": "0"}
        return request(host, "POST" if firebase else "PUT", f"{uri.path}?{uri.query}", b"after",
                       command if firebase else {"Content-Range": "bytes 0-4/5"})
    if route == "copy":
        return request(host, "POST", f"{target}/copyTo/b/{BUCKET}/o/{name}-copy", body, JSON)
    return request(host, "PUT" if route == "gcsPut" else "PATCH", target, body, JSON)


def exercise(host, index, case):
    name = f"typed-{index}.bin"
    route = case["Route"]
    initial = f"/upload{GCS}?uploadType=media&name={name}"
    code, _, created = request(host, "POST", initial, b"before", {"Content-Type": "image/png"})
    assert code == 200, (case, created)
    original = json.loads(created)
    status, _, data = write(host, name, route, fields(index, case["Length"]))
    assert status == (400 if case["Length"] == "control" else 200), (case, status, data)
    if status != 200:
        status_after, _, body = request(host, "GET", f"{GCS}/{name}")
        assert status_after == 200 and json.loads(body) == original, (case, body)
        assert request(host, "GET", f"{GCS}/{name}?alt=media")[2] == b"before"
        return status
    result = json.loads(data)
    if route == "copy":
        assert json.loads(request(host, "GET", f"{GCS}/{name}")[2]) == original
        name += "-copy"
    if route.endswith("Patch") or route == "gcsPut":
        assert result["generation"] == original["generation"]
        assert int(result["metageneration"]) == int(original["metageneration"]) + 1
    target = f"{FIREBASE if case['Read'] == 'firebase' else GCS}/{name}"
    if case["Length"] == "aboveLimit":
        verb = "PUT" if route == "gcsPut" and case["Read"] == "gcs" else "PATCH"
        code, _, updated = request(host, verb, target, b'{"cacheControl":"private"}', JSON)
        assert code == 200 and json.loads(updated)["contentType"] == result["contentType"], (case, updated)
    code, _, body = request(host, "GET", target)
    assert code == 200, (case, body)
    partial = case["Range"] == "partial"
    headers = {"Range": "bytes=1-3"} if partial else {}
    code, media_headers, blob = request(host, "GET", target + "?alt=media", headers=headers)
    wanted = b"after" if route.endswith(("Multipart", "Resumable")) else b"before"
    assert (code, blob) == ((206, wanted[1:4]) if partial else (200, wanted)), (case, code, blob)
    if case["Length"] not in ("absent", "null"):
        assert result["contentType"] == fields(index, case["Length"])["contentType"]
    return status, result["contentType"], json.loads(body)["contentType"], media_headers.get_all("Content-Type")


if __name__ == "__main__":
    compare("storage-metadata-type-size", exercise)
