"""Compare Storage object types from JSON metadata and resumable upload headers."""

import json
import random
from urllib.parse import urlsplit

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, JSON, compare
from storage_max_object_bytes import BUCKET


# A session must reject these values before issuing an upload URL. Custom values are checked after JSON coercion.
INVALID = {
    "control": {"contentType": "text/" + "a" * 251 + "\u001f"},
    "nul": {"contentType": "text/x\0a"},
    "tab": {"contentType": "text/\tx"},
    "del": {"contentType": "text/x\x7f"},
    "c1First": {"contentType": "text/x\u0080"},
    "c1Last": {"contentType": "text/x\u009f"},
    "disposition": {"contentDisposition": "attachment\r"},
    "encoding": {"contentEncoding": "g\nzip"},
    "language": {"contentLanguage": "en\x1f"},
    "cache": {"cacheControl": "\tprivate"},
    "custom": {"metadata": {"label": "hi\x1f"}},
    "key": {"metadata": {"a\x1fb": None}},
    "keyC1": {"metadata": {"a\u0085b": "ok"}},
    "nestedC1": {"metadata": {"k": ["a\u0085b"]}},
    "both": {"contentType": "bad\n", "metadata": {"label": "bad\r"}},
}


def fields(index, kind):
    if kind == "absent":
        return {}
    if kind == "null":
        return {"contentType": None}
    if kind == "nonString":
        return {"contentType": False}
    if kind in INVALID:
        return INVALID[kind]
    if kind == "afterC1":
        return {"contentType": "text/x\u00a0z"}
    if kind == "nestedC0":
        return {"contentType": "text/plain", "metadata": {"k": ["a\x1fb"]}}
    if kind == "hashMismatch":
        return {"md5Hash": "AAAAAAAAAAAAAAAAAAAAAA=="}
    length = {"empty": 0, "one": 1, "atLimit": 255, "aboveLimit": 256, "next": 257, "long": 4096,
              "random": random.Random(index + 55).randrange(258, 2049)}[kind]
    return {"contentType": "x" * length if length < 5 else "text/" + "a" * (length - 5)}


def upload_headers(index, kind):
    if kind == "missing":
        return {}
    rng = random.Random(index + 414)
    tail = "a" * rng.randrange(2, 255)
    pos = rng.randrange(1, len(tail))
    value = {"text": "image/webp", "trimmed": "\timage/webp\t", "tab": "image/\twebp",
             "longTab": "image/" + "x" * 250 + "\tz", "randomTab": tail[:pos] + "\t" + tail[pos:],
             "nonText": b"image/\t\xff"}[kind]
    return {"x-upload-content-type": value}


def start(host, name, case, document, index):
    firebase = case["Route"].startswith("fb")
    path = f"{FIREBASE}?name={name}" if firebase else f"/upload{GCS}?uploadType=resumable&name={name}"
    headers = {**JSON, "x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"} if firebase else JSON
    if case.get("Conflict") == "guard":
        path += "&ifGenerationMatch=invalid"
    headers = {**headers, **upload_headers(index, case.get("Header", "missing"))}
    code, reply, data = request(host, "POST", path, json.dumps(document).encode(), headers)
    keys = ("Location", "x-goog-upload-url", "x-goog-upload-control-url")
    urls = tuple((key in reply, bool(reply.get(key))) for key in keys)
    return (code, urls, reply.get("Content-Type"), data), reply.get("x-goog-upload-url" if firebase else "Location")


def write(host, name, route, document, url):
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
        uri = urlsplit(url)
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
    kind = case["Length"]
    document = fields(index, kind)
    conflict = case.get("Conflict")
    if conflict in ("custom", "encoding"):
        document = {**document, **INVALID[conflict]}
    header_tab = (route == "gcsResumable" and case.get("Header") in ("tab", "longTab", "randomTab")
                  and not isinstance(document.get("contentType"), str))
    started, url = None, None
    if route.endswith("Resumable"):
        started, url = start(host, name, case, document, index)
        if kind in INVALID or header_tab:
            assert started[0] == 400 and not any(present for present, _ in started[1]), (case, started)
        else:
            assert started[0] == 200 and url, (case, started)
    # A rejected start has no final request. In contrast, a valid declaration of the wrong hash fails at finalization.
    status = None
    if started is None or url:
        status, _, data = write(host, name, route, document, url)
        assert status == (400 if kind in INVALID or kind == "hashMismatch" else 200), (case, started, status, data)
    if status != 200:
        status_after, _, body = request(host, "GET", f"{GCS}/{name}")
        assert status_after == 200 and json.loads(body) == original, (case, body)
        assert request(host, "GET", f"{GCS}/{name}?alt=media")[2] == b"before"
        return started, status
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
    if isinstance(document.get("contentType"), str):
        assert result["contentType"] == document["contentType"]
    return started, status, result["contentType"], json.loads(body)["contentType"], media_headers.get_all("Content-Type")


if __name__ == "__main__":
    compare("storage-metadata-type-size-header", exercise)
    compare("storage-metadata-type-size", exercise)
