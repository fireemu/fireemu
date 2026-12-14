"""Compare, with Rust and in both profiles, the whole answer (status, content type and body) to metadata that holds a
control character, and what is stored when it is accepted.

Two sources: the metadata JSON of a PATCH, a JSON API multipart upload and a resumable session start (each of the five
header fields and a custom metadata key and value), and the HTTP headers an upload takes its content type from
(Content-Type of a Firebase, JSON API media and XML upload, X-Upload-Content-Type of a resumable start). The values
hold a tab, a C0 control, DEL, a C1 control, a line separator and text that is not ASCII.

usage: storage_metadata_controls.py NATIVE_CLI REFERENCE_CLI
"""

import http.client
import json
from pathlib import Path
import re
import sys
import urllib.parse

from storage_max_object_bytes import BUCKET
from storage_metadata_blank import observe

FIELDS = ["contentType", "contentDisposition", "contentEncoding", "contentLanguage", "cacheControl"]
VALUES = {"tab": "a\tb", "c0": "a\x01b", "del": "a\x7fb", "c1": "a\u0085b", "lsep": "a b", "text": "naïve"}
HEADER_VALUES = {"tab": b"text/a\tb", "del": b"text/a\x7fb", "latin1": b"text/a\xe9b", "utf8": b"text/a\xc3\xa9b",
                 "c0": b"text/a\x01b", "blank": b"  ", "plain": b"text/plain"}
NAME = "controls/obj.txt"
QUOTED = urllib.parse.quote(NAME, safe="")


def send(host, method, path, body=b"", headers=None):
    conn = http.client.HTTPConnection(host, timeout=5)
    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        conn.putheader("Authorization", "Bearer owner")
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, response.headers.get("Content-Type"), response.read()
    except (http.client.HTTPException, OSError) as error:
        return "error", type(error).__name__, b""
    finally:
        conn.close()


def multipart(meta, data=b"bytes"):
    boundary = "femu-controls"
    body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n".encode() + meta +
            f"\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n".encode() + data +
            f"\r\n--{boundary}--\r\n".encode())
    return body, {"Content-Type": f"multipart/related; boundary={boundary}"}


def json_cases():
    out = []
    for field in FIELDS + ["metadataKey", "metadataValue"]:
        for label, value in VALUES.items():
            if field == "metadataKey":
                doc = {"metadata": {value: "v"}}
            elif field == "metadataValue":
                doc = {"metadata": {"k": value}}
            else:
                doc = {field: value}
            for route in ("patch", "multipart", "resumable"):
                out.append((route, f"{field}/{label}", json.dumps(doc).encode()))
    return out


def header_cases():
    return [(route, f"header/{label}", value) for route in ("fb-media", "gcs-media", "xml-put", "resumable-header")
            for label, value in HEADER_VALUES.items()]


def stored(host):
    status, _, body = send(host, "GET", f"/storage/v1/b/{BUCKET}/o/{QUOTED}")
    if status != 200:
        return status
    doc = json.loads(body)
    custom = dict(doc.get("metadata") or {})
    custom.pop("firebaseStorageDownloadTokens", None)
    return {**{k: doc.get(k) for k in FIELDS}, "metadata": custom or doc.get("metadata") and {}}


def exercise(host, index, case):
    route, label, payload = case
    send(host, "DELETE", f"/storage/v1/b/{BUCKET}/o/{QUOTED}")
    if route == "patch":
        send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name={QUOTED}", b"x")
        answer = send(host, "PATCH", f"/storage/v1/b/{BUCKET}/o/{QUOTED}", payload,
                      {"Content-Type": "application/json"})
    elif route == "multipart":
        body, headers = multipart(payload)
        answer = send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=multipart&name={QUOTED}", body,
                      headers)
    elif route == "resumable":
        answer = send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=resumable&name={QUOTED}", payload,
                      {"Content-Type": "application/json"})
    elif route == "fb-media":
        answer = send(host, "POST", f"/v0/b/{BUCKET}/o?name={QUOTED}", b"x", {"Content-Type": payload})
    elif route == "gcs-media":
        answer = send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name={QUOTED}", b"x",
                      {"Content-Type": payload})
    elif route == "xml-put":
        answer = send(host, "PUT", f"/{BUCKET}/{QUOTED}", b"x", {"Content-Type": payload})
    else:
        answer = send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=resumable&name={QUOTED}", b"{}",
                      {"Content-Type": "application/json", "X-Upload-Content-Type": payload})
    status, ctype, body = answer
    return label, route, (status, ctype, normalized(body)), stored(host)


# Times, the random download token, and the generation (a time under strict, a counter the earlier cases advance in
# the emulator profile) differ between two servers without saying anything about metadata.
VOLATILE = {"timeCreated", "updated", "timeStorageClassUpdated", "timeFinalized", "downloadTokens", "generation", "id",
            "etag", "mediaLink"}


def normalized(body):
    """A JSON body as a value without its times, with the server's address hidden (each server reads its own clock
    and port, and the member order is compared by other tests); other bodies as text."""
    text = re.sub(r"127\.0\.0\.1:\d+", "<host>", body.decode("utf-8", "replace"))
    text = re.sub(r"upload_id=[^&\"\s]+", "upload_id=<id>", text)
    try:
        doc = json.loads(text)
    except ValueError:
        return text
    if isinstance(doc, dict):
        doc = {k: v for k, v in doc.items() if k not in VOLATILE}
    return json.dumps(doc, sort_keys=True)


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:3]]
    cases = json_cases() + header_cases()
    differences, total = [], 0
    for profile in ("emulator", "strict"):
        expected = observe(rust, True, profile, cases, exercise)
        actual = observe(native, False, profile, cases, exercise)
        total += len(cases)
        differences.extend((profile, left, right) for left, right in zip(expected, actual) if left != right)
    for profile, left, right in differences[:10]:
        print(f"{profile} {left[1]} {left[0]}\n  reference {left[2:]}\n  server    {right[2:]}", file=sys.stderr)
    if differences:
        sys.exit(f"storage_metadata_controls: {len(differences)} differences in {total} cases")
    print(f"storage_metadata_controls: {total} cases matched")


if __name__ == "__main__":
    main()
