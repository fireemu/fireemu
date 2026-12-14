"""Compare the Content-Disposition a metadata PATCH (or a form upload) stores and every media read sends back with
Rust.

The form-data upload (POST /{bucket}) takes the disposition from a content-disposition field, trimmed; a JSON
metadata PATCH sets contentDisposition as sent. An absent
field, an empty or blank one, a plain type and a value that already names a file are each uploaded under names
whose last segment needs RFC 5987 escaping, then read back through the JSON API, the Firebase media route and the
GCS media route.

usage: storage_disposition.py NATIVE_CLI REFERENCE_CLI [form|patch ...]
"""

import json
from pathlib import Path
import sys
import urllib.parse

from storage_gcs_cancel_id import request
from storage_max_object_bytes import BUCKET
from storage_metadata_blank import observe

FIELDS = {"absent": None, "empty": "", "blank": "  \t ", "inline": "inline", "attachment": " attachment ",
          "named": "attachment; filename*=utf-8''given.txt", "odd": "form-data; filename*=a; filename*=b",
          "c1": "inline\u0085", "control": "a\x01b", "del": "a\x7fb"}
NAMES = ["plain.txt", "dir/a b%c.bin", "dir/naïve résumé.pdf", "x/attr!#$&+^`|~.txt"]


def form(fields, data):
    boundary = "femu-disposition-boundary"
    out = b""
    for name, value in fields:
        out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n").encode() + value.encode()
        out += b"\r\n"
    out += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def exercise(host, index, case):
    route, field, name = case
    quoted = urllib.parse.quote(name, safe="")
    if route == "form":
        fields = [("key", name)]
        if FIELDS[field] is not None:
            fields.append(("content-disposition", FIELDS[field]))
        body, headers = form(fields, b"data")
        status = request(host, "POST", f"/{BUCKET}", body, headers)[0]
    else:
        status = request(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name={quoted}", b"data")[0]
        if FIELDS[field] is not None:
            patch = json.dumps({"contentDisposition": FIELDS[field]}).encode()
            status = (status, request(host, "PATCH", f"/storage/v1/b/{BUCKET}/o/{quoted}", patch,
                                      {"Content-Type": "application/json"})[0])
    meta = request(host, "GET", f"/storage/v1/b/{BUCKET}/o/{quoted}")
    stored = json.loads(meta[2]).get("contentDisposition", "<absent>") if meta[0] == 200 else meta[0]
    firebase = request(host, "GET", f"/v0/b/{BUCKET}/o/{quoted}?alt=media")
    gcs = request(host, "GET", f"/storage/v1/b/{BUCKET}/o/{quoted}?alt=media")
    download = request(host, "GET", f"/download/storage/v1/b/{BUCKET}/o/{quoted}?alt=media")
    return (status, stored, firebase[0], firebase[1].get("Content-Disposition"), gcs[0],
            gcs[1].get("Content-Disposition"), download[0], download[1].get("Content-Disposition"))


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:3]]
    # The form-data upload is not implemented in the server yet (it answers 501): pass "form" to compare it.
    routes = sys.argv[3:] or ["patch"]
    cases = [(route, field, name) for route in routes for field in FIELDS for name in NAMES]
    differences = []
    for profile in ("emulator", "strict"):
        expected = observe(rust, True, profile, cases, exercise)
        actual = observe(native, False, profile, cases, exercise)
        differences.extend((profile, case, left, right) for case, left, right in zip(cases, expected, actual)
                           if left != right)
    for difference in differences[:8]:
        print(difference, file=sys.stderr)
    if differences:
        sys.exit(f"storage_disposition: {len(differences)} differences in {2 * len(cases)} cases")
    print(f"storage_disposition: {2 * len(cases)} metadata writes and their reads matched")


if __name__ == "__main__":
    main()
