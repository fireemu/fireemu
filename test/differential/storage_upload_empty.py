"""Compare optional multipart metadata in upload responses, object reads and GCS listings."""

import json
import random

from storage_gcs_cancel_id import request
from storage_metadata_blank import FIREBASE, GCS, compare


def exercise(host, index, case):
    name = f"upload-{index:04d}"
    generator = random.Random(index)
    fields = {"contentLanguage": ("Language", generator.choice(["en", "ja", "de"])),
              "contentEncoding": ("Encoding", "br"),
              "cacheControl": ("Cache", f"max-age={generator.randrange(1000)}")}
    doc = {"name": name}
    for key, (axis, value) in fields.items():
        if case[axis] != "omitted":
            doc[key] = {"null": None, "empty": "", "text": value, "number": 3, "single": "x"}[case[axis]]
    body = ("--part\r\nContent-Type: application/json\r\n\r\n" + json.dumps(doc) +
            "\r\n--part\r\nContent-Type: text/plain\r\n\r\nx\r\n--part--\r\n").encode()
    headers = {"Content-Type": "multipart/related; boundary=part"}
    path = f"/upload{GCS}?uploadType=multipart"
    if case["API"] == "firebase":
        path = f"{FIREBASE}?name={name}"
        headers["x-goog-upload-protocol"] = "multipart"

    def metadata(*args):
        status, _, data = request(host, *args)
        assert status == 200, (case, status, data)
        resource = json.loads(data)
        if "items" in resource:
            resource, = resource["items"]
        assert resource["name"] == name
        return {key: resource[key] for key in fields if key in resource}

    uploaded = metadata("POST", path, body, headers)
    listed = metadata("GET", f"{GCS}?prefix={name}")
    gcs = metadata("GET", f"{GCS}/{name}")
    firebase = metadata("GET", f"{FIREBASE}/{name}")
    assert request(host, "GET", f"{GCS}/{name}?alt=media")[2] == b"x"
    return uploaded, listed, gcs, firebase


if __name__ == "__main__":
    compare("storage-upload-empty", exercise)
