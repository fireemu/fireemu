"""Compare the XML API's object upload and delete (PUT and DELETE /{bucket}/{name}) with Rust in both profiles.

The emulator profile takes them unsigned; strict accepts Bearer credentials or a V4 signed URL. The cases cover the signed-header
list (missing, empty entry, a header it names that is absent, spellings and repeats), the content-length range header
(in range, outside, unreadable, unsigned), the expiry parameters, conflicting repeats, the Content-Type that becomes the
object's, object and bucket names, and a delete with and without credentials, of a present and a missing object.

The multipart cases compare initiation and routing with Rust. After initiation, the native server alone can run the XML lifecycle against the Cloud Storage API contract.

usage: storage_xml_put_delete.py NATIVE_CLI REFERENCE_CLI
"""

import csv
import hashlib
import http.client
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET

if not __debug__:
    raise SystemExit("storage_xml_put_delete requires Python without optimization")

from storage_max_object_bytes import BUCKET
from storage_metadata_blank import observe

NAME = "xml/obj.txt"
FUTURE_DATE = "20991231T000000Z"
PAST_DATE = "20000101T000000Z"


def check(condition, detail):
    if not condition:
        raise AssertionError(detail)


def signed(date=FUTURE_DATE, expires="900", headers="host", extra=""):
    q = (f"X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=sa%40p.iam.gserviceaccount.com%2F20991231%2Fauto"
         f"%2Fstorage%2Fgoog4_request&X-Goog-Date={date}&X-Goog-Expires={expires}")
    if headers is not None:
        q += f"&X-Goog-SignedHeaders={urllib.parse.quote(headers, safe='')}"
    return q + "&X-Goog-Signature=abcdef" + extra


CASES = [
    # (label, method, name, query, headers, body, auth)
    ("put-unsigned", "PUT", NAME, "", {}, b"hello", False),
    ("put-unsigned-bearer", "PUT", NAME, "", {}, b"hello", True),
    ("put-content-type", "PUT", NAME, "", {"Content-Type": "text/x-put"}, b"hello", False),
    ("put-tab-type", "PUT", NAME, "", {"Content-Type": "text/a\tb"}, b"hello", False),
    ("put-long-type", "PUT", NAME, "", {"Content-Type": "t/" + "x" * 300}, b"hello", False),
    ("put-empty", "PUT", NAME, "", {}, b"", False),
    ("put-signed", "PUT", NAME, signed(), {}, b"hello", False),
    ("put-signed-names-type", "PUT", NAME, signed(headers="content-type;host"), {"Content-Type": "text/y"}, b"x", False),
    ("put-signed-missing-header", "PUT", NAME, signed(headers="host;x-goog-meta-a"), {}, b"x", False),
    ("put-signed-empty-entry", "PUT", NAME, signed(headers="host;"), {}, b"x", False),
    ("put-signed-no-list", "PUT", NAME, signed(headers=None), {}, b"x", False),
    ("put-lower-list", "PUT", NAME, "x-goog-signedheaders=host%3Bx-goog-meta-a", {}, b"x", False),
    ("put-list-unsigned", "PUT", NAME, "X-Goog-SignedHeaders=host%3Bx-goog-meta-a", {}, b"x", False),
    ("put-list-repeat", "PUT", NAME, "X-Goog-SignedHeaders=x-goog-meta-a&X-Goog-SignedHeaders=host", {}, b"x", False),
    ("put-expired", "PUT", NAME, signed(date=PAST_DATE), {}, b"x", False),
    ("put-bad-expires", "PUT", NAME, signed(expires="abc"), {}, b"x", False),
    ("put-conflicting", "PUT", NAME, signed(extra="&X-Goog-Date=20990101T000000Z"), {}, b"x", False),
    ("put-repeat-same", "PUT", NAME, signed(extra=f"&X-Goog-Date={FUTURE_DATE}"), {}, b"x", False),
    ("put-range-in", "PUT", NAME, "", {"x-goog-content-length-range": "0,10"}, b"hello", False),
    ("put-range-over", "PUT", NAME, "", {"x-goog-content-length-range": "0,3"}, b"hello", False),
    ("put-range-under", "PUT", NAME, "", {"x-goog-content-length-range": "9,10"}, b"hello", False),
    ("put-range-bad", "PUT", NAME, "", {"x-goog-content-length-range": "a,b"}, b"hello", False),
    ("put-range-signed-unnamed", "PUT", NAME, signed(), {"x-goog-content-length-range": "0,10"}, b"hello", False),
    ("put-range-signed-named", "PUT", NAME, signed(headers="host;x-goog-content-length-range"),
     {"x-goog-content-length-range": "0,10"}, b"hello", False),
    ("put-bad-name", "PUT", "a%0Ab", "", {}, b"x", False),
    ("put-long-name", "PUT", "k" * 1025, "", {}, b"x", False),
    ("put-upper-bucket", "PUT", NAME, "", {}, b"x", False, "UPPER-bucket"),
    ("delete-missing", "DELETE", "xml/none.txt", "", {}, b"", True),
    ("delete-unsigned-anon", "DELETE", NAME, "", {}, b"", False),
    ("delete-bearer", "DELETE", NAME, "", {}, b"", True),
    ("delete-client-marker", "DELETE", NAME, "", {"x-goog-api-client": "gl-go/1"}, b"", False),
    ("delete-signed", "DELETE", NAME, signed(), {}, b"", False),
    ("delete-expired", "DELETE", NAME, signed(date=PAST_DATE), {}, b"", False),
    ("delete-conflicting", "DELETE", NAME, signed(extra="&X-Goog-Date=20990101T000000Z"), {}, b"", True),
    ("delete-bad-name", "DELETE", "a%0Ab", "", {}, b"", True),
]
# Paths the JSON API's router reserves (`fallback_route`: a PUT or DELETE under `internal`, `v0`, `storage/v1` or
# `upload/storage/v1`, judged on the path as sent with its leading slashes trimmed) and spellings around them.
RULES = b'{"rules":{"files":[{"name":"s.rules","content":"service firebase.storage { match /b/{b}/o { match /{p=**} { allow read; } } }"}]}}'
for raw in ("/internal/setRule%73", "/internal/setRules/", "//internal/setRules", "/%69nternal/setRules",
            "/internal//setRules", "///internal/setRules//", "/v0/b/x", "/storage/v1/b/x", "/%73torage/v1/b/x",
            "/upload/storage/v1/b/x/o", "/download/storage/v1/b/x/o/y", "/internal", "/b/x/o"):
    for method in ("PUT", "DELETE"):
        CASES.append((f"raw-{method}-{raw}", method, raw, "", {"Content-Type": "application/json"}, RULES, True))


def send(host, method, path, body=b"", headers=None):
    conn = http.client.HTTPConnection(host, timeout=5)
    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        for name, value in (headers or {}).items():
            conn.putheader(name, value)
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        r = conn.getresponse()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), r.read()
    finally:
        conn.close()


SHOWN = ("content-type", "etag", "x-goog-hash", "x-goog-stored-content-encoding", "x-goog-stored-content-length",
         "content-length")


def normalized(body):
    text = body.decode("utf-8", "replace")
    return re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+Z", "<time>", text)


def stored(host, name):
    status, _, body = send(host, "GET", f"/storage/v1/b/{BUCKET}/o/{urllib.parse.quote(name, safe='')}", b"",
                           {"Authorization": "Bearer owner"})
    if status != 200:
        return status
    doc = json.loads(body)
    return {k: doc.get(k) for k in ("contentType", "size", "md5Hash", "crc32c", "metadata")}


def exercise(host, index, case):
    label, method, name, query, headers, body, auth = case[:7]
    bucket = case[7] if len(case) > 7 else BUCKET
    # Each case starts from the same object: present for a delete, absent for an upload.
    send(host, "DELETE", f"/storage/v1/b/{BUCKET}/o/{urllib.parse.quote(NAME, safe='')}", b"",
         {"Authorization": "Bearer owner"})
    if method == "DELETE" and name == NAME:
        send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name={urllib.parse.quote(NAME)}", b"x",
             {"Authorization": "Bearer owner"})
    hdrs = dict(headers)
    if auth:
        hdrs["Authorization"] = "Bearer owner"
    path = (name if label.startswith("raw-") else f"/{bucket}/{name}") + (f"?{query}" if query else "")
    status, response_headers, response_body = send(host, method, path, body, hdrs)
    shown = {k: response_headers.get(k) for k in SHOWN}
    if "x-goog-generation" in response_headers:
        shown["x-goog-generation"] = "present"
    decoded = NAME if label.startswith("raw-") else urllib.parse.unquote(name)
    return label, (status, shown, normalized(response_body)), stored(host, decoded if "\n" not in decoded else NAME)


def rsa_v4(key, canonical):
    hashed = hashlib.sha256(canonical.encode()).hexdigest()
    message = f"GOOG4-RSA-SHA256\n{FUTURE_DATE}\n20991231/auto/storage/goog4_request\n{hashed}"
    with tempfile.TemporaryFile() as data:
        data.write(message.encode())
        data.seek(0)
        signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", "/dev/stdin",
                                             f"/dev/fd/{data.fileno()}"], input=key, pass_fds=(data.fileno(),))
    return signature.hex()


# Compare signed payloads and verify the exact canonical request reported on failure.
def payload_cases(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage-payload.tsv"
    with table.open() as stream:
        cases = list(csv.reader(stream, delimiter="\t"))[1:]
    cases.extend([["binary", "part", "bare", "mixed"], ["text", "absent", "port", "lower"]])
    # Only the public key goes to disk. OpenSSL reads the ephemeral private key from stdin.
    key = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
    public = subprocess.check_output(["openssl", "pkey", "-pubout"], input=key)
    with tempfile.TemporaryDirectory() as directory:
        pem = Path(directory) / "public.pem"
        pem.write_bytes(public)
        config = {"storage": {"signedUrlKeys": [str(pem)]},
                  "daemon": {"clock": "frozen", "clockStart": "2099-12-31T00:00:00Z"}}

        lifecycle_cases(native, rust, key, config)

        port_retries = []

        def upload(host, index, case, reference=False):
            kind, mode, endpoint, spelling = case
            body = {"text": b"hello", "empty": b"", "binary": b"a\x00\xff"}[kind]
            digest = hashlib.sha256(body).hexdigest()
            wrong = digest[:-1] + ("1" if digest[-1] == "0" else "0")
            value = dict(match=digest, wrong=wrong, part=wrong, absent=digest,
                         upper=digest.upper(), short=digest[:-1], long=digest + "0", invalid="z" * 64,
                         unsigned="UNSIGNED-PAYLOAD", missing="UNSIGNED-PAYLOAD",
                         streaming="STREAMING-GOOG4-RSA-SHA256-PAYLOAD", blank="")[mode]
            name = f"payload-{index}"
            path = f"/{BUCKET}/{name}"
            authority = host if endpoint == "port" else host.rsplit(":", 1)[0]
            fields = {"host": authority}
            headers = {}
            if mode != "missing":
                fields["x-goog-content-sha256"] = value
            if mode not in ("missing", "absent"):
                headers["x-goog-content-sha256" if spelling == "lower" else "X-Goog-Content-Sha256"] = value
            names = ";".join(fields)
            query = signed(headers=names).split("&X-Goog-Signature=")[0]
            if mode == "part":
                query += "&partNumber=1&uploadId=example"
            lines = "".join(f"{k}:{v}\n" for k, v in fields.items())
            canonical = f"PUT\n{path}\n{query}\n{lines}\n{names}\n{value}"
            target = f"{path}?{query}&X-Goog-Signature={rsa_v4(key, canonical)}"
            status, _, raw = send(host, "PUT", target, body, headers)
            xml = ET.fromstring(raw) if raw else None
            # Rust retains the first canonical request when verification succeeds on the portless retry.
            reported = canonical.replace(f"host:{authority}\n", f"host:{host}\n", 1) if reference else canonical
            if status == 403 and reported != canonical:
                port_retries.append("/".join(case))
            if status == 403 and xml.findtext("CanonicalRequest") != reported:
                raise AssertionError((case, "the server verified a different canonical request"))
            read, _, saved = send(host, "GET", f"/storage/v1/b/{BUCKET}/o/{name}?alt=media",
                                  headers={"Authorization": "Bearer owner"})
            if read != 404 and (read != 200 or saved != body):
                raise AssertionError((case, "unexpected stored bytes", read))
            return [status, xml.findtext("Code") if xml is not None else None,
                    xml.findtext("Message") if xml is not None else None, read]

        actual = observe(native, False, "strict", cases, upload, config)
        expected = observe(rust, True, "strict", cases, lambda *args: upload(*args, reference=True), config)
    known = json.loads(Path(__file__).with_name("storage_xml_payload_known.json").read_text())
    if not known["canonical_reason"].strip() or sorted(port_retries) != known["port_retries"]:
        raise AssertionError(f"New or stale canonical host differences: {sorted(port_retries)}")
    check(len(expected) == len(actual) == len(cases) == 32, "case count")
    differences = {}
    for case, left, right in zip(cases, expected, actual):
        mode = case[1]
        wanted = [200, None, None, 200] if mode in ("match", "unsigned", "missing") else [
            403, "SignatureDoesNotMatch", "Access denied.", 404]
        if mode == "absent":
            wanted = [400, "MalformedSecurityHeader", "Invalid argument.", 404]
        if right != wanted:
            raise AssertionError((case, right, wanted))
        if left != right:
            differences["/".join(case)] = [left, right]
    if not known["reason"].strip() or differences != known["differences"]:
        raise AssertionError(f"New or stale payload differences: {differences}")
    print(f"storage_xml_payload: {len(cases)} cases, {len(differences)} known differences")


NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
MINIMUM = 5 * 1024 * 1024


def xml_result(body, root, elements):
    xml = ET.fromstring(body)
    check(xml.tag == NS + root, xml.tag)
    check([node.tag for node in xml] == [NS + name for name in elements], root)
    return xml


def lifecycle_cases(native, rust, key, config):
    table = Path(__file__).resolve().parents[2] / "verification/pict/storage_xml_mpu.tsv"
    with table.open() as stream:
        cases = list(csv.reader(stream, delimiter="\t"))[1:]
    auth = {"Authorization": "Bearer owner"}

    def run(host, index, case, reference=False):
        sequence, number, size, access, profile = case
        name = f"mpu-{index}"
        path = f"/{BUCKET}/{name}"
        media = f"/storage/v1/b/{BUCKET}/o/{name}"
        default = "signed" if profile == "strict" else "unsigned"

        def request(method, query, body=b"", mode=default, target=path, headers=None, expected=200, code=None):
            fields = {"host": host}
            headers = dict(headers or {})
            if mode == "expired":
                query = signed(date="20000101T000000Z") + "&" + query
            elif mode in ("signed", "wrongHash"):
                value = "UNSIGNED-PAYLOAD"
                if method == "PUT":
                    value = hashlib.sha256(body + (b"x" if mode == "wrongHash" else b"")).hexdigest()
                    fields["x-goog-content-sha256"] = headers["x-goog-content-sha256"] = value
                fields.update({k.lower(): v for k, v in headers.items()})
                fields = dict(sorted(fields.items()))
                names = ";".join(fields)
                query = signed(headers=names).split("&X-Goog-Signature=")[0] + "&" + query
                lines = "".join(f"{k}:{v}\n" for k, v in fields.items())
                canonical = f"{method}\n{target}\n{query}\n{lines}\n{names}\n{value}"
                query += "&X-Goog-Signature=" + rsa_v4(key, canonical)
            status, response, raw = send(host, method, target + "?" + query, body, headers)
            if reference:
                return status
            check(status == expected, (case, method, status, expected))
            if code:
                check(ET.fromstring(raw).findtext("Code") == code, (case, method, code))
            return status, response, raw

        storage_class = "ARCHIVE" if sequence == "combine" else "STANDARD"
        started = request("POST", "uploads=", headers={
            **({"x-goog-storage-class": storage_class} if storage_class != "STANDARD" else {}),
            "Content-Type": "text/mpu", "x-goog-meta-origin": "init", "Cache-Control": "public, max-age=60",
            "Content-Disposition": "inline", "Content-Encoding": "identity", "Content-Language": "en",
        })
        if reference:
            return started
        xml = xml_result(started[2], "InitiateMultipartUploadResult", ["Bucket", "Key", "UploadId"])
        check(xml.findtext(NS + "Bucket") == BUCKET and xml.findtext(NS + "Key") == name, case)
        uid = xml.findtext(NS + "UploadId")
        check(uid, case)
        query = "uploadId=" + urllib.parse.quote(uid, safe="")

        def listed():
            _, _, raw = request("GET", "uploads=", target=f"/{BUCKET}")
            bucket = ET.fromstring(raw)
            check(bucket.tag == NS + "ListMultipartUploadsResult" and bucket.findtext(NS + "Bucket") == BUCKET, case)
            return [(item.findtext(NS + "Key"), item.findtext(NS + "UploadId")) for item in bucket.findall(NS + "Upload")]

        check(listed() == [(name, uid)], case)
        request("GET", query, target=path + "-other", expected=404, code="NoSuchUpload")

        def put(n, data, mode=default, expected=200, code=None):
            _, response, raw = request("PUT", f"partNumber={n}&{query}", data, mode, expected=expected, code=code)
            if expected == 200:
                tag = '"' + hashlib.md5(data).hexdigest() + '"'
                check(response.get("etag") == tag and not raw, case)
                check(response["x-goog-storage-class"] == storage_class, case)
                return tag

        # An authorization refusal must leave the part list empty. Retry with valid credentials to exercise the rest of the row.
        content = b"z" * dict(tiny=3, below=MINIMUM - 1, minimum=MINIMUM)[size]
        accepted = default
        if access == "expired":
            put(number, content, access, 400, "ExpiredToken")
        elif access == "wrongHash":
            put(number, content, access, 403, "SignatureDoesNotMatch")
        elif access == "unsigned" and profile == "strict":
            put(number, content, access, 403, "AccessDenied")
        else:
            accepted = access
        if number in ("0", "10001"):
            put(number, content, accepted, 400, "InvalidArgument")
            number = "1"
        check(not ET.fromstring(request("GET", query)[2]).findall(NS + "Part"), case)
        if sequence == "overwrite":
            old = put(number, b"old")
        tag = put(number, content, accepted)
        parts = [(int(number), tag, content)]
        if sequence in ("combine", "reverse"):
            other = 1 if number == "10000" else 10000
            extra = b"y" * MINIMUM if other == 1 or sequence == "reverse" else b"end"
            parts.append((other, put(other, extra), extra))
            parts.sort()
        _, _, raw = request("GET", query)
        listing = ET.fromstring(raw)
        check(listing.tag == NS + "ListPartsResult" and listing.findtext(NS + "UploadId") == uid, case)
        check(listing.findtext(NS + "StorageClass") == storage_class, case)
        entries = listing.findall(NS + "Part")
        check(len(entries) == len(parts), case)
        for item, (num, etag, data) in zip(entries, parts):
            check([field.tag for field in item] == [NS + x for x in ("PartNumber", "LastModified", "ETag", "Size")], case)
            check([item.findtext(NS + x) for x in ("PartNumber", "ETag", "Size")] == [str(num), etag, str(len(data))], case)
        check(send(host, "GET", media, headers=auth)[0] == 404, case)

        def complete(selected, **kwargs):
            payload = "".join(f"<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>" for n, e, _ in selected)
            document = f'<CompleteMultipartUpload xmlns="{NS[1:-1]}">{payload}</CompleteMultipartUpload>'
            if sequence == "combine":
                document = document.replace("><", ">\r\n  <") + "\n"
            return request("POST", query, document.encode(), **kwargs)

        if sequence == "overwrite":
            complete([(int(number), old, content)], expected=400, code="InvalidPart")
        if sequence == "reverse":
            complete(reversed(parts), expected=400, code="InvalidPartOrder")
        if sequence == "mismatch":
            complete([(int(number), '"00000000000000000000000000000000"', content)], expected=400, code="InvalidPart")
        if sequence == "abort" or any(len(p[2]) < MINIMUM for p in parts[:-1]):
            if sequence != "abort":
                complete(parts, expected=400, code="InvalidArgument")
            request("DELETE", query, expected=204)
            request("DELETE", query, expected=404, code="NoSuchUpload")
            complete(parts, expected=404, code="NoSuchUpload")
            check(send(host, "GET", media, headers=auth)[0] == 404, case)
        else:
            _, completed, raw = complete(parts)
            xml = xml_result(raw, "CompleteMultipartUploadResult", ["Location", "Bucket", "Key", "ETag"])
            check(xml.findtext(NS + "Bucket") == BUCKET and xml.findtext(NS + "Key") == name, case)
            check(xml.findtext(NS + "Location") == f"http://{BUCKET}.storage.googleapis.com/{name}", case)
            check(re.fullmatch(r'"[a-f0-9]{32}-' + str(len(parts)) + '"', xml.findtext(NS + "ETag")), case)
            before = json.loads(send(host, "GET", media, headers=auth)[2])
            check("md5Hash" not in before and before["etag"], case)
            # JSON and XML may use different entity tags. Compare the two XML responses.
            status, response, data = send(host, "GET", path, headers=auth)
            check(status == 200 and response["etag"] == xml.findtext(NS + "ETag"), case)
            check(response["x-goog-meta-origin"] == "init" and "md5=" not in response["x-goog-hash"], case)
            for header in ("etag", "x-goog-hash", "x-goog-generation", "x-goog-storage-class"):
                check(completed[header] == response[header], (case, header))
            check(completed["x-goog-generation"] == before["generation"], case)
            check(completed["x-goog-hash"] == "crc32c=" + before["crc32c"], case)
            check(response["x-goog-storage-class"] == before["storageClass"] == storage_class, case)
            if profile == "strict":
                invalid, ranged, _ = send(host, "GET", f"/v0/b/{BUCKET}/o/{name}?alt=media",
                                          headers={**auth, "Range": "bytes=99999999-"})
                check(invalid == 416, (case, invalid))
                for header in ("etag", "x-goog-hash", "x-goog-storage-class"):
                    check(ranged[header] == response[header], (case, "range", header))
            check(data == b"".join(p[2] for p in parts), case)
            check(before["cacheControl"] == "public, max-age=60" and before["contentDisposition"] == "inline", case)
            check(before["contentEncoding"] == "identity" and before["contentLanguage"] == "en", case)
            check(before["contentType"] == "text/mpu" and before["metadata"]["origin"] == "init", case)
            complete(parts, expected=404, code="NoSuchUpload")
            check(json.loads(send(host, "GET", media, headers=auth)[2])["generation"] == before["generation"], case)
            check(send(host, "GET", media + "?alt=media", headers=auth)[2] == b"".join(p[2] for p in parts), case)
        request("GET", query, expected=404, code="NoSuchUpload")
        put(number, b"late", expected=404, code="NoSuchUpload")
        check(not listed(), "case count")
        return started[0]

    differences = {}
    for profile in ("strict", "emulator"):
        rows = [row for row in cases if row[-1] == profile]
        settings = config if profile == "strict" else {"daemon": config["daemon"]}
        expected = observe(rust, True, profile, rows, lambda *args: run(*args, reference=True), settings)
        actual = observe(native, False, profile, rows, run, settings)
        check(len(rows) == len(expected) == len(actual), "case count")
        for row, left, right in zip(rows, expected, actual):
            if left != right:
                differences["/".join(row)] = [left, right]
    known = json.loads(Path(__file__).with_name("storage_xml_mpu_known.json").read_text())
    check(known["reason"].strip() and known["differences"] == differences, differences)
    print(f"storage_xml_mpu: {len(cases)} lifecycle cases, {len(differences)} known initiation differences")


def multipart_cases(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/xml-refusal.tsv"
    with table.open() as stream:
        cases = list(csv.reader(stream, delimiter="\t"))[1:]
    auth = {"Authorization": "Bearer owner"}

    def probe(host, index, case):
        op, state, spelling = case
        name = f"part-{index}"
        if state == "present":
            check(send(host, "POST", f"/upload/storage/v1/b/{BUCKET}/o?uploadType=media&name={name}",
                        b"original", auth)[0] == 200, case)
        method = dict(put="PUT", initiate="POST", complete="POST", list="GET", abort="DELETE")[op]
        key = "uploads" if op == "initiate" else "uploadId=u"
        query = dict(plain=key, encoded="%75" + key[1:], repeated=key + "&" + key)[spelling]
        if op == "put":
            query += "&partNumber=1"
        status, headers, body = send(host, method, f"/{BUCKET}/{name}?{query}", b"part" if method == "PUT" else b"", auth)
        code = None
        if headers.get("content-type", "").startswith("application/xml"):
            xml = ET.fromstring(body)
            code = xml.findtext("Code")
        if op == "initiate" and status == 200:
            xml = xml_result(body, "InitiateMultipartUploadResult", ["Bucket", "Key", "UploadId"])
            uid = xml.findtext(NS + "UploadId")
            check(uid and xml.findtext(NS + "Bucket") == BUCKET and xml.findtext(NS + "Key") == name, case)
            target = f"/{BUCKET}/{name}?uploadId=" + urllib.parse.quote(uid, safe="")
            listed, _, raw = send(host, "GET", target, headers=auth)
            listing = ET.fromstring(raw)
            check(listed == 200 and listing.tag == NS + "ListPartsResult", case)
            check(listing.findtext(NS + "UploadId") == uid and listing.findtext(NS + "Key") == name, case)
            check(send(host, "DELETE", target, headers=auth)[0] == 204, case)
            check(send(host, "GET", target, headers=auth)[0] == 404, case)
        read, _, data = send(host, "GET", f"/storage/v1/b/{BUCKET}/o/{name}?alt=media", headers=auth)
        check(read == 404 or (read == 200 and data in (b"original", b"part")), case)
        return [status, code, "absent" if read == 404 else data.decode()]

    expected = observe(rust, True, "emulator", cases, probe)
    actual = observe(native, False, "emulator", cases, probe)
    differences = {}
    check(len(cases) == len(expected) == len(actual) == 16, "case count")
    for case, left, right in zip(cases, expected, actual):
        status, code = (200, None) if case[0] == "initiate" else (404, "NoSuchUpload")
        check(right == [status, code, "absent" if case[1] == "absent" else "original"], (case, right))
        if left != right:
            differences["/".join(case)] = left
    known = json.loads(Path(__file__).with_name("storage_xml_refusal_known.json").read_text())
    check(known["reason"].strip() and differences == known["reference"], differences)
    print(f"storage_xml_refusal: {len(cases)} cases, {len(differences)} known differences")


def multipart_metadata(host, index, case):
    auth = {"Authorization": "Bearer owner"}
    name = "a b#c?d%é/file"
    encoded = urllib.parse.quote(name, safe="")
    path = f"/{BUCKET}/{encoded}"
    media = f"/storage/v1/b/{BUCKET}/o/{encoded}"
    late = "&".join(f"x{i}=0" for i in range(33))
    issues = []

    def expect(actual, expected, field):
        if actual != expected:
            issues.append(field)

    def xml(method, target, data=b"", headers=None):
        status, response, raw = send(host, method, target, data, headers or auth)
        check(status == 200, (method, status))
        return response, ET.fromstring(raw) if raw else None

    invalid, _, _ = send(host, "POST", path + "?uploads", headers={**auth, "x-goog-storage-class": "INVALID"})
    expect(invalid, 400, "invalid class")
    _, started = xml("POST", path + "?uploads", headers={**auth, "x-goog-storage-class": "NEARLINE"})
    uid = urllib.parse.quote(started.findtext(NS + "UploadId"), safe="")
    target = path + "?uploadId=" + uid
    _, bucket = xml("GET", f"/{BUCKET}?uploads&{late}&encoding-type=url&prefix=a%20")
    expect(bucket.findtext(NS + "Prefix"), "a%20", "prefix")
    expect(bucket.findtext(NS + "EncodingType"), "url", "encoding")
    upload = bucket.find(NS + "Upload")
    expect(upload.findtext(NS + "Key"), encoded, "key")
    expect(upload.findtext(NS + "StorageClass"), "NEARLINE", "upload class")
    _, filtered = xml("GET", f"/{BUCKET}?uploads&{late}&prefix=other")
    expect(len(filtered.findall(NS + "Upload")), 0, "filter")
    _, skipped = xml("GET", f"/{BUCKET}?uploads&{late}&key-marker={encoded}&max-uploads=2&encoding-type=url")
    expect(skipped.findtext(NS + "MaxUploads"), "2", "upload limit")
    expect(skipped.findtext(NS + "KeyMarker"), encoded, "key marker")
    expect(len(skipped.findall(NS + "Upload")), 0, "skip marker")
    _, folded = xml("GET", f"/{BUCKET}?uploads&{late}&delimiter=%2F&encoding-type=url")
    expect(folded.findtext(NS + "CommonPrefixes/" + NS + "Prefix"), encoded[:-4], "common prefix")
    headers, _ = xml("PUT", target + "&partNumber=1", b"one")
    _, parts = xml("GET", target + f"&{late}&part-number-marker=1&max-parts=2")
    expect(parts.findtext(NS + "StorageClass"), "NEARLINE", "parts class")
    expect(parts.findtext(NS + "MaxParts"), "2", "limit")
    expect(len(parts.findall(NS + "Part")), 0, "marker")
    body = f'<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{headers["etag"]}</ETag></Part></CompleteMultipartUpload>'
    completed, result = xml("POST", target, body.encode())
    expect(result.findtext(NS + "Location"), f"http://{BUCKET}.storage.googleapis.com/{encoded}", "location")
    expect(result.findtext(NS + "Key"), name, "decoded key")
    before = json.loads(send(host, "GET", media, headers=auth)[2])
    expect(before["storageClass"], "NEARLINE", "object class")
    status, _, raw = send(host, "PATCH", media, b'{"metadata":{"note":"changed"}}',
                          {**auth, "Content-Type": "application/json"})
    check(status == 200, ("patch", status))
    after = json.loads(raw)
    expect(after["etag"] != before["etag"], True, "JSON etag")
    expect(after["generation"], before["generation"], "generation")
    expect(int(after["metageneration"]), int(before["metageneration"]) + 1, "metageneration")
    status, response, data = send(host, "GET", path, headers=auth)
    check(status == 200 and data == b"one", "readback")
    expect(response["etag"] != completed["etag"], True, "XML etag")
    expect(response["x-goog-storage-class"], "NEARLINE", "patched class")
    expect(response["x-goog-hash"], "crc32c=" + before["crc32c"], "patched checksum")
    check(not issues, issues)


def bucket_post(host, index, query):
    status, _, raw = send(host, "POST", f"/{BUCKET}?{query}")
    return [status, ET.fromstring(raw).findtext("Code")]


def production_xml(host, index, profile):
    auth = {"Authorization": "Bearer owner"}
    path = f"/{BUCKET}/xml-test"
    headers = {**auth, "Content-Type": "text/plain", "Content-Language": "en", "Content-Encoding": "identity",
               "Cache-Control": "public, max-age=120", "Content-Disposition": 'attachment; filename="a.txt"',
               "x-goog-storage-class": "NEARLINE", "X-Goog-Meta-K": "v1", "x-goog-if-generation-match": "0"}
    if profile == "strict":
        assert send(host, "PUT", path)[0] == 403
        assert send(host, "POST", path + "?uploads")[0] == 403
    assert send(host, "PUT", path, headers={**auth, "Origin": "https://example.org"})[0] == 403
    status, created, _ = send(host, "PUT", path, b"abc", headers)
    assert status == 200, (profile, status)
    assert send(host, "PUT", path, b"bad", headers)[0] == 412
    doc = json.loads(send(host, "GET", f"/storage/v1/b/{BUCKET}/o/xml-test", headers=auth)[2])
    for field, header in zip(("contentType", "contentLanguage", "contentEncoding", "cacheControl", "contentDisposition",
                              "storageClass"), ("Content-Type", "Content-Language", "Content-Encoding", "Cache-Control",
                                                "Content-Disposition", "x-goog-storage-class")):
        assert doc.get(field) == headers[header], (field, doc)
    assert doc["metadata"]["k"] == "v1"
    for method in ("GET", "HEAD"):
        status, result, body = send(host, method, path, headers=auth)
        assert status == 200 and body == (b"abc" if method == "GET" else b"")
        assert result["last-modified"] and result["x-goog-meta-k"] == "v1"
        assert "x-goog-metadatageneration" not in result
        for key in ("etag", "x-goog-generation", "x-goog-metageneration", "x-goog-stored-content-length"):
            assert result[key] == created[key], (key, result)
        for key, value, expected in (("If-None-Match", created["etag"], 304), ("If-Match", '"other"', 412),
                                     ("If-Match", created["etag"], 200), ("If-None-Match", '"other"', 200)):
            status, _, raw = send(host, method, path, headers={**auth, key: value})
            assert status == expected, (method, key, status)
            if method == "HEAD" or status == 304:
                assert not raw
            elif status == 412:
                assert ET.fromstring(raw).findtext("Code") == "PreconditionFailed"
    for start in range(12):
        status, result, raw = send(host, "GET", path, headers={**auth, "Range": f"bytes={start}-"})
        if start < 3:
            assert status == 206 and raw == b"abc"[start:]
        else:
            assert status == 416 and result["content-range"] == "bytes */3"
            assert ET.fromstring(raw).findtext("Code") == "InvalidRange"
    for length in (0, 1, 127, 256, 4097):
        data = bytes(i % 256 for i in range(length))
        assert send(host, "PUT", path, data, auth)[0] == 200
        status, result, raw = send(host, "PUT", path, headers={**auth, "x-goog-copy-source": path})
        assert status == 200 and ET.fromstring(raw).findtext("ETag") == result["etag"]
        assert send(host, "GET", path, headers=auth)[2] == data


def main():
    native, rust = [Path(arg).resolve() for arg in sys.argv[1:3]]
    multipart_cases(native, rust)
    for profile in ("strict", "emulator"):
        observe(native, False, profile, [profile], production_xml)
        observe(native, False, profile, [None], multipart_metadata)
    payload_cases(native, rust)
    differences, total = [], 0
    for profile in ("emulator", "strict"):
        # GCS XML multipart initiation and completion require an object. A part number belongs on a part PUT.
        # https://cloud.google.com/storage/docs/xml-api/reference-headers
        # Rust refuses the feature wholesale. We authenticate first in strict mode and reject the missing object otherwise.
        queries = ["uploads", "uploadId=x", "partNumber=1"]
        refusal = [403, "AccessDenied"] if profile == "strict" else [400, "InvalidArgument"]
        for binary, reference, answer in ((native, False, refusal), (rust, True, [400, "NotImplemented"])):
            replies = observe(binary, reference, profile, queries, bucket_post)
            check(replies == [answer] * len(queries), (binary, profile, queries, replies))
        expected = observe(rust, True, profile, CASES, exercise)
        actual = observe(native, False, profile, CASES, exercise)
        total += len(CASES)
        # w3a_04_xml_bearer_put supersedes the Rust denial. A following DELETE can now find the object.
        admitted = {"put-unsigned-bearer", "raw-PUT-/%69nternal/setRules", "raw-PUT-/%73torage/v1/b/x",
                    "raw-PUT-/download/storage/v1/b/x/o/y"}
        deleted = {"raw-DELETE-/%69nternal/setRules", "raw-DELETE-/%73torage/v1/b/x"}
        for left, right in zip(expected, actual):
            if profile == "strict" and left[0] in admitted:
                check(right[1][0] == 200 and right[1][1].get("x-goog-generation") == "present", right)
            elif profile == "strict" and left[0] in deleted:
                check(right[1][0] == 204 and not right[1][2], right)
            elif left != right:
                differences.append((profile, left, right))
    for profile, left, right in differences[:10]:
        print(f"{profile} {left[0]}\n  reference {left[1:]}\n  server    {right[1:]}", file=sys.stderr)
    if differences:
        sys.exit(f"storage_xml_put_delete: {len(differences)} differences in {total} cases")
    print(f"storage_xml_put_delete: {total} cases matched")


if __name__ == "__main__":
    main()
