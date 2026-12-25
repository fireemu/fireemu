"""Compare resumable upload spill ownership, replay and failed writes."""
import csv
import json
import os
import pathlib
import resource
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from storage_max_object_bytes import BUCKET, launch_command

MIB = 1024 * 1024
THRESHOLD = 2048
FILE_LIMIT = 4096


def limit_file_writes():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_LIMIT, FILE_LIMIT))


def exercise(binary, reference, directory, row):
    root = pathlib.Path(directory)
    config = root / "fireemu.json"
    ready = root / "ready.json"
    spool = root / "spool"
    spool.mkdir()
    case = row["Case"]
    threshold = 8 * MIB if case == "large" else THRESHOLD
    limit = 20 * MIB if case == "large" else 8192
    settings = {"maxObjectBytes": limit, "spillObjectBytes": threshold}
    if case == "quota":
        settings["maxStoredBytes"] = 4096
    config.write_text(json.dumps({"schemaVersion": 1, "profile": row["Profile"], "storage": settings}))
    child = subprocess.Popen(launch_command(binary, config, ready, reference), stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={**os.environ, "TMPDIR": str(spool)},
                             preexec_fn=limit_file_writes if case in ("fault", "promote_fault") else None)
    try:
        deadline = time.monotonic() + 10
        while not ready.exists() and time.monotonic() < deadline:
            if child.poll() is not None:
                raise AssertionError(child.returncode)
            time.sleep(.02)
        addr = json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]

        def request(method, path, data=None, extra=None):
            headers = {"Authorization": "Bearer owner", "Content-Type": "application/json", **(extra or {})}
            req = urllib.request.Request(f"http://{addr}{path}", method=method, data=data, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=5) as res:
                    return res.status, res.headers, res.read()
            except urllib.error.HTTPError as res:
                return res.code, res.headers, res.read()

        def files():
            return sorted((p.name, p.stat().st_size) for p in spool.rglob("*")
                          if p.name.startswith(("spill-", "femu-storage-blob.")) and p.is_file())

        fb = row["Dialect"] == "firebase"
        collection = f"/v0/b/{BUCKET}/o" if fb else f"/storage/v1/b/{BUCKET}/o"
        def put_media(name, body):
            media_upload = collection + "?name=" + name
            if not fb:
                media_upload = "/upload" + media_upload + "&uploadType=media"
            return request("POST", media_upload, body, {"Content-Type": "application/octet-stream"})

        if case == "quota":
            quota = b"k" * 3000
            assert put_media("quota.bin", quota)[0] == 200
        elif case in ("fault", "promote_fault"):
            assert put_media("fixture.bin", b"existing bytes")[0] == 200
        baseline = set(files())
        if fb:
            command_headers = {"x-goog-upload-protocol": "resumable", "x-goog-upload-command": "start"}
            options = request("POST", collection + "?name=fixture.bin", b"{}", command_headers)
            location = options[1]["x-goog-upload-url"]
        else:
            options = request("POST", "/upload" + collection + "?uploadType=resumable&name=fixture.bin", b"{}")
            location = options[1]["location"]
        assert options[0] == 200, options
        url = urllib.parse.urlsplit(location)
        path = f"{url.path}?{url.query}"

        def chunk(offset, data, *, final=False):
            if fb:
                command = "upload, finalize" if final else "upload"
                return request("POST", path, data, {"x-goog-upload-protocol": "resumable",
                               "x-goog-upload-command": command, "x-goog-upload-offset": str(offset)})
            if case == "large":
                span = f"bytes {offset}-{offset + len(data) - 1}/{17 * MIB + 1}"
            else:
                span = f"bytes {offset}-*/*" if final else f"bytes {offset}-{offset + len(data) - 1}/*"
            return request("PUT", path, data, {"Content-Range": span})

        def status():
            if fb:
                return request("POST", path, b"", {"x-goog-upload-command": "query"})
            return request("PUT", path, b"", {"Content-Range": "bytes */*"})

        def progress(res):
            return (res[0], res[1].get("range"), res[1].get("x-goog-upload-status"),
                    res[1].get("x-goog-upload-size-received"))

        obj = collection + "/fixture.bin"
        def session_files():
            return [entry for entry in files() if entry not in baseline]

        accepted = 200 if fb else 308
        initial = b"a" * (threshold - 1)
        assert chunk(0, initial)[0] == accepted
        observed = [len(session_files())]
        if case not in ("below", "promote_fault", "quota"):
            if case == "large":
                crossing = b"B" * (9 * MIB) + b"!"
            else:
                crossing = b"B!" if case == "above" else b"B"
            assert chunk(len(initial), crossing)[0] == accepted
            initial += crossing
        held = session_files()
        observed.append([size for _, size in held])
        if not fb and case in ("exact", "above"):
            assert chunk(0, b"X" * len(initial))[0] == 308
            assert session_files() == held
            assert chunk(len(initial) - 1, b"Yz")[0] == 308
            initial += b"z"
            held = session_files()
        if case == "cancel":
            result = request("POST", path, b"", {"x-goog-upload-command": "cancel"}) if fb else request("DELETE", path)
            observed.extend([result[0], len(session_files()), request("GET", obj + "?alt=media")[0]])
        else:
            if case in ("fault", "promote_fault"):
                failed = chunk(len(initial), b"q" * (FILE_LIMIT + 1 - len(initial)))
                error = json.loads(failed[2])["error"] if failed[0] == 503 else failed[2]
                observed.append((failed[0], failed[1].get("Retry-After"), error))
                observed.append(progress(status()))
                observed.append(len(session_files()))
                unchanged = request("GET", obj + "?alt=media")
                assert unchanged[0] == 200 and unchanged[2] == b"existing bytes"
                observed.append(unchanged[2])
            if case == "quota":
                blocked = chunk(len(initial), b"c", final=True)
                observed.extend([blocked[0], progress(status()), [size for _, size in session_files()],
                                 request("GET", collection + "/quota.bin?alt=media")[2] == quota])
                assert request("DELETE", collection + "/quota.bin")[0] == 204
                held = session_files()
            if case == "below":
                final = chunk(len(initial), b"", final=True)
            else:
                final = chunk(len(initial), b"c", final=True)
                initial += b"c"
            assert final[0] == 200, final
            metadata = json.loads(final[2])
            after = session_files()
            observed.extend([(metadata.get("size"), metadata.get("md5Hash"), metadata.get("crc32c")),
                             [size for _, size in after], bool(held and after and held[0][0] == after[0][0]),
                             request("GET", obj + "?alt=media")[2] == initial,
                             request("DELETE", obj)[0], len(files())])
        return observed
    finally:
        child.stdin.close()
        try:
            child.wait(8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(8)


def main():
    native, reference = [pathlib.Path(arg).resolve() for arg in sys.argv[1:]]
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-resumable-spill.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    for row in rows:
        results = []
        for binary, is_rust in ((reference, True), (native, False)):
            with tempfile.TemporaryDirectory() as directory:
                try:
                    results.append(exercise(binary, is_rust, directory, row))
                except (AssertionError, json.JSONDecodeError) as error:
                    if is_rust:
                        raise AssertionError(row) from error
                    results.append(str(error))
        if results[0] != results[1]:
            differences.append((row, *results))
    assert not differences, differences
    print(f"{len(rows)} Storage resumable spill cases match")


if __name__ == "__main__":
    main()
