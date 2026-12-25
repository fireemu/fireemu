"""Compare omitted, null and empty content types across Storage metadata and media reads."""

import json
from urllib.parse import urlsplit

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, JSON, compare


def write_object(host, name, case):
    route = case["Write"]
    metadata = json.dumps({"contentType": "", "name": name}).encode()
    if route == "multipart":
        body = (b"--Type\r\nContent-Type: application/json\r\n\r\n" + metadata +
                b"\r\n--Type\r\nContent-Type: image/png\r\n\r\nhello\r\n--Type--\r\n")
        return request(host, "POST", f"/upload{GCS}?uploadType=multipart&name={name}", body,
                       {"Content-Type": "multipart/related; boundary=Type"})
    if route in ("gcsResumable", "fbResumable"):
        firebase = route == "fbResumable"
        start = {**JSON, "x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"}
        url = f"{FIREBASE}?name={name}" if firebase else f"/upload{GCS}?uploadType=resumable&name={name}"
        code, headers, body = request(host, "POST", url, metadata, start if firebase else JSON)
        assert code == 200, (case, body)
        uri = urlsplit(headers["x-goog-upload-url" if firebase else "Location"])
        finalize = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "upload, finalize",
                    "x-goog-upload-offset": "0"}
        return request(host, "POST" if firebase else "PUT", f"{uri.path}?{uri.query}", b"hello",
                       finalize if firebase else {"Content-Range": "bytes 0-4/5"})
    url = f"/upload{GCS}?uploadType=media&name={name}"
    assert request(host, "POST", url, b"hello", {"Content-Type": "image/png"})[0] == 200
    verb = "PUT" if case["Write"] == "put" else "PATCH"
    write = FIREBASE if case["Write"] == "firebase" else GCS
    fields = {"absent": {}, "empty": {"contentType": ""}, "normal": {"contentType": "text/plain"},
              "null": {"contentType": None}}
    return request(host, verb, f"{write}/{name}", json.dumps(fields[case["Type"]]).encode(), JSON)


def exercise(host, index, case):
    name = f"media-{index}"
    code, _, updated = write_object(host, name, case)
    assert code == 200, (case, updated)
    saved = json.loads(updated)["contentType"]
    read = {"gcs": GCS, "firebase": FIREBASE, "download": "/download" + GCS}[case["Read"]]
    media = case["Response"] == "media"
    path = f"{read}/{name}" + ("?alt=media" if media else "")
    headers = {"Range": "bytes=1-3"} if case["Range"] == "partial" else {}
    status, reply, data = request(host, "GET", path, headers=headers)
    types = reply.get_all("Content-Type")
    if not media and data.startswith(b"{"):
        data = json.loads(data)["contentType"]
    return saved, status, types, data, reply.get_all("Content-Disposition") if media and case["Read"] != "firebase" else None


if __name__ == "__main__":
    compare("storage-type-readback", exercise)
