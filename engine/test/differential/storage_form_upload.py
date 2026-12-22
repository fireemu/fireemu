"""Compare the form-data upload (POST /{bucket}, multipart/form-data) with Rust in both profiles.

Each case posts one form and records the answer (status, content type, body), then reads the object back through the
JSON API (the metadata fields a form sets) and its bytes. The cases cover the Content-Type and boundary, how the body
splits into parts (CRLF and LF lines, a part without a name, without a header block, repeated key and file parts),
the fields that set metadata (trimmed, empty, custom metadata of any case, control characters, text that is not
UTF-8), the object and bucket names, and under strict the signed policy: unsigned, malformed in each way the reference
names, expired, each condition form and the content-length-range.

usage: storage_form_upload.py NATIVE_CLI REFERENCE_CLI
"""

import base64
import http.client
import json
from pathlib import Path
import re
import sys
import urllib.parse

from storage_max_object_bytes import BUCKET
from storage_metadata_blank import observe

BOUNDARY = "femu-form-boundary"
FUTURE = "2099-01-01T00:00:00Z"
PAST = "2000-01-01T00:00:00Z"


def send(host, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection(host, timeout=5)
    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        conn.putheader("Content-Length", str(len(body or b"")))
        conn.endheaders(body or b"")
        response = conn.getresponse()
        return response.status, response.headers, response.read()
    finally:
        conn.close()


def part(name, value, filename=None, content_type=None, eol=b"\r\n"):
    head = f'Content-Disposition: form-data; name="{name}"'.encode()
    if filename is not None:
        head += f'; filename="{filename}"'.encode()
    lines = [head]
    if content_type is not None:
        lines.append(b"Content-Type: " + content_type.encode())
    raw = value if isinstance(value, bytes) else value.encode()
    return eol.join(lines) + eol + eol + raw


def body_of(parts, eol=b"\r\n", boundary=BOUNDARY):
    out = b""
    for p in parts:
        out += b"--" + boundary.encode() + eol + p + eol
    return out + b"--" + boundary.encode() + b"--" + eol


def policy(conditions, expiration=FUTURE, raw=None):
    doc = raw if raw is not None else json.dumps({"expiration": expiration, "conditions": conditions}).encode()
    return base64.b64encode(doc).decode()


def signed(text):
    return [part("policy", text), part("x-goog-signature", "abcdef")]


FILE = part("file", b"form-bytes", "f.bin", "application/x-test")
CT = f"multipart/form-data; boundary={BOUNDARY}"


def case(label, fields, *, ct=CT, key="form/obj.txt", file=FILE, path=None, raw_body=None, eol=b"\r\n"):
    parts = ([part("key", key)] if key is not None else []) + fields + ([file] if file is not None else [])
    body = raw_body if raw_body is not None else body_of(parts, eol)
    return {"label": label, "ct": ct, "body": body, "path": path or f"/{BUCKET}", "key": key}


OK_POLICY = signed(policy([["starts-with", "$key", "form/"], {"bucket": BUCKET}, ["content-length-range", 0, 100]]))

CASES = [
    case("plain", []),
    case("plain-signed", OK_POLICY),
    case("no-content-type", [], ct=None),
    case("text-plain", [], ct="text/plain"),
    case("upper-media-type", [], ct=f"Multipart/Form-Data; boundary={BOUNDARY}"),
    case("no-boundary", [], ct="multipart/form-data"),
    case("quoted-boundary", [], ct=f'multipart/form-data; boundary="{BOUNDARY}"'),
    case("single-quoted-boundary", [], ct=f"multipart/form-data; boundary='{BOUNDARY}'"),
    case("long-boundary", [], ct="multipart/form-data; boundary=" + "b" * 71),
    case("boundary-70", [], ct="multipart/form-data; boundary=" + "b" * 70,
         raw_body=body_of([part("key", "form/b70"), FILE], boundary="b" * 70)),
    case("lf-lines", [], eol=b"\n"),
    case("no-delimiter", [], raw_body=b"nothing here"),
    case("closing-only", [], raw_body=b"--" + BOUNDARY.encode() + b"--\r\n"),
    case("unclosed", [], raw_body=b"--" + BOUNDARY.encode() + b"\r\n" + part("key", "k")),
    case("nameless-part", [b'Content-Disposition: form-data\r\n\r\nx']),
    case("headerless-part", [b"just bytes"]),
    case("missing-key", [], key=None),
    case("missing-file", [], file=None),
    case("two-keys", [part("key", "form/first")]),
    case("two-files", [part("file", b"other", "g.bin", "text/plain")]),
    case("file-without-type", [], file=part("file", b"typeless", "f.bin")),
    case("metadata", [part("content-type", " text/x-set "), part("cache-control", "max-age=60"),
                      part("content-disposition", " inline "), part("content-encoding", "identity"),
                      part("content-language", "ja"), part("x-goog-meta-Color", "Blue "),
                      part("X-Goog-Meta-color", "green"), part("x-goog-meta-z", "")]),
    case("empty-headers", [part("cache-control", ""), part("content-disposition", "  "), part("content-language", "")]),
    case("download-tokens", [part("x-goog-meta-firebaseStorageDownloadTokens", "t1,t2")]),
    case("control-type", [part("content-type", "text/a\x01b")]),
    case("tab-language", [part("content-language", "j\ta")]),
    case("c1-cache", [part("cache-control", "max\u0085age")]),
    case("del-encoding", [part("content-encoding", "gz\x7fip")]),
    case("control-meta-value", [part("x-goog-meta-a", "v\x02")]),
    case("control-meta-key", [part("x-goog-meta-k\x01y", "v")]),
    case("tab-meta-key", [part("x-goog-meta-k\ty", "v")]),
    case("file-type-control", [], file=part("file", b"x", "f.bin", "text/\x03")),
    case("not-utf8-value", [part("x-goog-meta-raw", b"a\xffb\xe2\x82")]),
    case("empty-key", [], key=""),
    case("newline-key", [], key="a\nb"),
    case("long-key", [], key="k" * 1025),
    case("upper-bucket", [], path="/UPPER-bucket"),
    case("trailing-slash", [], path=f"/{BUCKET}/"),
    case("big-metadata", [part("x-goog-meta-big", "v" * 9000)]),
    # The signed policy (strict).
    case("unsigned-policy", [part("policy", policy([]))]),
    case("signature-only", [part("x-goog-signature", "abc")]),
    case("legacy-signature", [part("policy", policy([])), part("signature", "abc")]),
    case("not-base64", signed("!!!")),
    case("base64-padding-stops", signed(policy([]) + "=garbage")),
    case("urlsafe-base64", signed(base64.urlsafe_b64encode(json.dumps(
        {"expiration": FUTURE, "conditions": [["eq", "$key", "form/obj.txt"]]}).encode()).decode())),
    case("not-json", signed(policy(None, raw=b"{nope"))),
    case("empty-policy", signed("")),
    case("not-object", signed(policy(None, raw=b"[1]"))),
    case("no-expiration", signed(policy(None, raw=b'{"conditions":[]}'))),
    case("bad-expiration", signed(policy([], expiration="tomorrow"))),
    case("no-conditions", signed(policy(None, raw=json.dumps({"expiration": FUTURE}).encode()))),
    case("expired", signed(policy([], expiration=PAST))),
    case("eq-fails", signed(policy([["eq", "$key", "other"]]))),
    case("eq-case-op", signed(policy([["EQ", "$key", "form/obj.txt"]]))),
    case("starts-with-fails", signed(policy([["starts-with", "$key", "nope/"]]))),
    case("bucket-condition", signed(policy([["eq", "$bucket", BUCKET]]))),
    case("bucket-condition-fails", signed(policy([{"bucket": "elsewhere"}]))),
    case("object-condition", signed(policy([{"key": "form/obj.txt", "x-goog-meta-a": "1"}])) + [part("x-goog-meta-a", "1")]),
    case("object-condition-fails", signed(policy([{"x-goog-meta-a": "2", "key": "form/obj.txt"}]))),
    case("object-not-string", signed(policy([{"key": 1}]))),
    case("missing-field-empty", signed(policy([["eq", "$x-goog-meta-none", ""]]))),
    case("range-too-large", signed(policy([["content-length-range", 0, 3]]))),
    case("range-too-small", signed(policy([["content-length-range", 100, 200]]))),
    case("range-not-numbers", signed(policy([["content-length-range", "0", 10]]))),
    case("range-float", signed(policy([["content-length-range", 0, 10.0]]))),
    case("range-negative", signed(policy([["content-length-range", -1, 10]]))),
    case("unknown-condition", signed(policy([["eq", "$key"]]))),
    case("unknown-op", signed(policy([["ends-with", "$key", "x"]]))),
    case("scalar-condition", signed(policy(["key"]))),
    case("escaped-condition", signed(policy([["eq", "$key", "a\"b\\c\u0001é"]]))),
    case("signed-bad-name", signed(policy([])), key="a\nb"),
]


# Under strict an unsigned form stops at the policy: the field and name cases again with a policy that holds.
SIGNED_AGAIN = {"plain", "lf-lines", "two-keys", "two-files", "file-without-type", "metadata", "empty-headers",
                "download-tokens", "control-type", "tab-language", "c1-cache", "del-encoding", "control-meta-value",
                "control-meta-key", "tab-meta-key", "file-type-control", "not-utf8-value", "big-metadata"}
OPEN_POLICY = signed(policy([["starts-with", "$key", ""]]))
for c in list(CASES):
    if c["label"] in SIGNED_AGAIN:
        parts_body = c["body"]
        marker = b"--" + BOUNDARY.encode()
        eol = b"\n" if c["label"] == "lf-lines" else b"\r\n"
        extra = b"".join(marker + eol + p + eol for p in OPEN_POLICY)
        CASES.append(dict(c, label=c["label"] + "+policy", body=extra + parts_body))
for key in ("", "a\nb", "k" * 1025, "x/" + "\u00e9" * 600):
    CASES.append(case("policy-name-" + str(len(key)), OPEN_POLICY, key=key))


def exercise(host, index, c):
    headers = {"Authorization": "Bearer owner"}
    if c["ct"] is not None:
        headers["Content-Type"] = c["ct"]
    status, response_headers, body = send(host, "POST", c["path"], c["body"], headers)
    # The clock note names the instants the policy was judged at; each server reads its own.
    text = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+Z", "<time>", body.decode("utf-8", "replace"))
    answer = (status, response_headers.get("Content-Type"), text)
    stored = None
    if status == 204 and c["key"]:
        quoted = urllib.parse.quote(c["key"], safe="")
        meta = send(host, "GET", f"/storage/v1/b/{BUCKET}/o/{quoted}", None, {"Authorization": "Bearer owner"})
        media = send(host, "GET", f"/storage/v1/b/{BUCKET}/o/{quoted}?alt=media", None,
                     {"Authorization": "Bearer owner"})
        doc = json.loads(meta[2]) if meta[0] == 200 else {}
        keep = ("contentType", "contentDisposition", "contentEncoding", "contentLanguage", "cacheControl", "metadata",
                "size", "md5Hash", "crc32c")
        stored = (meta[0], {k: doc.get(k) for k in keep}, media[0], media[2])
        # Each case uploads the same name: remove it so the next case starts from no object.
        send(host, "DELETE", f"/storage/v1/b/{BUCKET}/o/{quoted}", None, {"Authorization": "Bearer owner"})
    return c["label"], answer, stored


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:3]]
    differences, total = [], 0
    for profile in ("emulator", "strict"):
        expected = observe(rust, True, profile, CASES, exercise)
        actual = observe(native, False, profile, CASES, exercise)
        total += len(CASES)
        differences.extend((profile, left, right) for left, right in zip(expected, actual) if left != right)
    for profile, left, right in differences[:8]:
        print(f"{profile} {left[0]}\n  reference {left[1:]}\n  server    {right[1:]}", file=sys.stderr)
    if differences:
        sys.exit(f"storage_form_upload: {len(differences)} differences in {total} cases")
    print(f"storage_form_upload: {total} form uploads matched")


if __name__ == "__main__":
    main()
