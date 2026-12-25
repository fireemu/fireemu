"""Check multipart part headers, error wire formats and persistence on both Storage APIs."""

import json

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, compare


def header(kind, value):
    return {"valid": f"content-TYPE: {value}\r\n", "absent": "", "other": "X-Note: only\r\n",
            "empty": "Content-Type: \r\n"}[kind]


def exercise(host, index, case):
    name = f"part-{index}.txt"
    original = f"/upload{GCS}?uploadType=media&name={name}"
    assert request(host, "POST", original, b"before", {"Content-Type": "image/png"})[0] == 200
    headers = {"Content-Type": "multipart/related; boundary=TypeBoundary"}
    path = f"/upload{GCS}?uploadType=multipart&name={name}"
    if case["Fallback"] == "yes":
        headers["x-upload-content-type"] = "application/pdf"
    if case["Route"] == "firebase":
        headers["x-goog-upload-protocol"] = "multipart"
        path = f"{FIREBASE}?name={name}"
    fields = {"name": name}
    if case["Declared"] != "absent":
        fields["contentType"] = {"explicit": "application/xml", "null": None, "empty": ""}[case["Declared"]]
    metadata = header(case["Metadata"], "application/json")
    variants = {"one": "x", "atLimit": "x" * 255, "aboveLimit": "x" * 256}
    kind = case["Data"]
    media = header("valid" if kind in variants else kind, variants.get(kind, "image/jpeg"))
    body = (f"--TypeBoundary\r\n{metadata}\r\n{json.dumps(fields)}\r\n"
            f"--TypeBoundary\r\n{media}\r\nafter\r\n--TypeBoundary--\r\n").encode()
    status, reply, data = request(host, "POST", path, body, headers)
    assert status in (200, 400), (case, status, data)
    target = f"{GCS}/{name}"
    code, _, stored = request(host, "GET", target)
    assert code == 200
    code, media_headers, blob = request(host, "GET", target + "?alt=media")
    assert code == 200 and blob == (b"before" if status == 400 else b"after")
    return (status, reply.get_all("content-type"), data if status == 400 else json.loads(data)["contentType"],
            json.loads(stored)["contentType"], media_headers.get_all("content-type"))


if __name__ == "__main__":
    compare("storage-multipart-type", exercise)
