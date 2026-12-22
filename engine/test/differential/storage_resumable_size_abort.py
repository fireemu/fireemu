"""Compare resumable-size refusals, status queries, and subsequent retries."""
import argparse
import csv
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from storage_max_object_bytes import BUCKET, launch_command


def exercise(binary, config, reference, profile, rows):
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "storage": {"maxObjectBytes": 3}}))
    ready = config.parent / "ready"
    ready.unlink(missing_ok=True)
    child = subprocess.Popen(launch_command(binary, config, ready, reference), stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 30
        while not ready.exists() and time.monotonic() < deadline:
            if child.poll() is not None:
                raise AssertionError(child.returncode)
            time.sleep(.02)
        addr = json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]
        base = f"http://{addr}"

        def request(method, path, data=None, headers=None):
            hdr = {"Authorization": "Bearer owner", "Content-Type": "application/json", **(headers or {})}
            req = urllib.request.Request(base + path, data=data, headers=hdr, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5) as response:
                    return response.status, response.headers, response.read()
            except urllib.error.HTTPError as response:
                return response.code, response.headers, response.read()

        def result(reply):
            status, headers, body = reply
            fields = ("range", "x-goog-upload-status", "x-goog-upload-size-received")
            progress = {key: headers[key] for key in fields if key in headers}
            parsed = json.loads(body) if body.startswith(b"{") else body
            if status == 200 and isinstance(parsed, dict) and "size" in parsed:
                parsed = {key: parsed[key] for key in ("name", "size")}
            return status, progress, parsed

        results = []
        for row in rows:
            dialect, case = row["Dialect"], row["Case"]
            name = f"{dialect}-{case}"
            if dialect == "gcs":
                route = f"/storage/v1/b/{BUCKET}/o"
                status, headers, _ = request("POST", f"/upload{route}?uploadType=resumable&name={name}", b"{}")
                assert status == 200, status
                url = urllib.parse.urlsplit(headers["location"])
                path = f"{url.path}?{url.query}"

                def issue(span, data):
                    return request("PUT", path, data, {"Content-Range": span})

                if case == "declared":
                    answers = [issue("bytes 0-0/4", b"a"), issue("bytes */*", b""),
                               issue("bytes 0-2/3", b"abc")]
                else:
                    span = "bytes 2-*/*" if case == "finalize" else "bytes 2-3/*"
                    answers = [issue("bytes 0-1/*", b"ab"), issue(span, b"cd"),
                               issue("bytes */*", b""), issue("bytes 2-2/3", b"c")]
            else:
                route = f"/v0/b/{BUCKET}/o"
                status, headers, _ = request("POST", f"{route}?name={name}&uploadType=resumable", b"{}",
                                             {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"})
                assert status == 200, status
                url = urllib.parse.urlsplit(headers["x-goog-upload-url"])
                path = f"{url.path}?{url.query}"

                def issue(command, offset, data):
                    return request("POST", path, data, {"x-goog-upload-protocol": "resumable",
                                   "x-goog-upload-command": command, "x-goog-upload-offset": str(offset)})

                command = "upload, finalize" if case == "finalize" else "upload"
                answers = [issue("upload", 0, b"ab"), issue(command, 2, b"cd"),
                           issue("query", 0, b""), issue("upload, finalize", 2, b"c")]
            final_status, _, final_body = request("GET", f"{route}/{name}?alt=media")
            results.append((row, [result(answer) for answer in answers], final_status,
                            final_body if final_status == 200 else None))
        if profile == "strict":
            objects = f"/storage/v1/b/{BUCKET}/o"
            for kind in ("media", "multipart"):
                def media_body(data):
                    if kind == "media":
                        return data, "application/octet-stream"
                    return (b"--test-boundary\r\nContent-Type: application/json\r\n\r\n{}\r\n"
                            b"--test-boundary\r\nContent-Type: application/octet-stream\r\n\r\n"
                            + data + b"\r\n--test-boundary--", "multipart/related; boundary=test-boundary")

                def upload_object(name, data, *, guarded=False):
                    body, content_type = media_body(data)
                    guard = "&ifGenerationMatch=0" if guarded else ""
                    return request("POST", f"/upload{objects}?uploadType={kind}&name={name}{guard}", body,
                                   {"Content-Type": content_type})

                name = f"{kind}-existing"
                assert upload_object(name, b"old")[0] == 200
                existing = request("GET", f"{objects}/{name}")
                above = result(upload_object(name, b"abcd", guarded=True))
                exact = upload_object(name, b"abc", guarded=True)[0]
                existing_after = request("GET", f"{objects}/{name}")
                generation_unchanged = json.loads(existing[2])["generation"] == json.loads(existing_after[2])["generation"]
                _, _, content = request("GET", f"{objects}/{name}?alt=media")
                absent = f"{kind}-new"
                new_above = result(upload_object(absent, b"abcd", guarded=True))
                new_missing = request("GET", f"{objects}/{absent}")[0]
                new_exact = result(upload_object(absent, b"abc", guarded=True))
                results.append((kind, above, exact, generation_unchanged, content, new_above, new_missing, new_exact))
        return results
    finally:
        child.stdin.close()
        try:
            child.wait(8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-resumable-size-abort.tsv"
    with table.open(newline="") as stream, tempfile.TemporaryDirectory() as directory:
        rows = list(csv.DictReader(stream, delimiter="\t"))
        failures = []
        for profile in ("strict", "emulator"):
            selected = [row for row in rows if row["Profile"] == profile]
            config = pathlib.Path(directory, "fireemu.json")
            rust = exercise(args.reference.resolve(), config, True, profile, selected)
            native = exercise(args.native.resolve(), config, False, profile, selected)
            failures.extend((want, got) for want, got in zip(rust, native) if want != got)
        assert not failures, failures
        print(f"{len(rows)} resumable size cases and 2 guarded GCS media/multipart sequences match")


if __name__ == "__main__":
    main()
