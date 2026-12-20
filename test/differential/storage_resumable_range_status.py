"""Compare GCS status queries and resumable declared-size state."""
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
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "storage": {"maxObjectBytes": 5}}))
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

        def request(method, path, data=None, content_range=None):
            headers = {"Authorization": "Bearer owner", "Content-Type": "application/json"}
            if content_range is not None:
                headers["Content-Range"] = content_range
            req = urllib.request.Request(f"http://{addr}{path}", data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=5) as response:
                    return response.status, response.headers, response.read()
            except urllib.error.HTTPError as response:
                return response.code, response.headers, response.read()

        def observe(response):
            status, headers, body = response
            message = None
            if body.startswith(b"{") and status == 400:
                message = json.loads(body)["error"]["message"]
            return status, headers.get("range"), message

        observations = []
        for row in rows:
            case, phase = row["Case"], row["Phase"]
            name = f"{case}-{phase}"
            route = f"/storage/v1/b/{BUCKET}/o"
            code, headers, _ = request("POST", f"/upload{route}?uploadType=resumable&name={name}", b"{}")
            assert code == 200, code
            url = urllib.parse.urlsplit(headers["location"])
            path = f"{url.path}?{url.query}"

            def put(span, data=b""):
                return observe(request("PUT", path, data, span))

            def fetch():
                status, _, body = request("GET", f"{route}/{name}?alt=media")
                return status, body if status == 200 else None

            if case == "wildcard_space":
                # The wildcard must follow the slash directly. A rejected chunk must leave the session empty.
                results = [put("bytes 0-*/ *", b"ab"), put("bytes 0-*/\t*\t", b"cd"), put("bytes */*"),
                           put("bytes 0-*/*\t", b"ok"), fetch()]
                assert [result[0] for result in results] == [400, 400, 308, 200, 200], results
                assert results[2][1] is None and results[-1][1] == b"ok", results
            elif case == "decimal_space":
                results = [put("bytes 0-*/ \t2", b"ok"), fetch()]
                assert results[0][0] == 200 and results[1] == (200, b"ok"), results
            elif phase == "empty":
                results = [put("bytes */0"), put("bytes */*"), fetch(), put("bytes 0-*/*"), fetch()]
            elif phase == "final":
                results = [put("bytes 0-1/2", b"ab"), put("bytes */0"), put("bytes */2"), fetch()]
            elif case == "status":
                results = [put("bytes 0-1/*", b"ab"), put("bytes */2"), fetch(), put("bytes */0", b"discard"),
                           put("bytes */6"), put("bytes 2-3/4", b"cd"), fetch()]
            elif case == "total":
                results = [put("bytes 0-1/4", b"ab"), put("bytes 2-3/5", b"CD"), put("bytes */*"), fetch(),
                           put("bytes 2-3/4", b"cd"), fetch()]
            else:
                results = [put("bytes 0-1/4", b"ab"), put("bytes 2-*/*", b"c"), put("bytes */4"), fetch()]
            observations.append((row, results))
        return observations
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
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-resumable-range-status.tsv"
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
        print(f"{len(rows)} GCS resumable range and status cases match")


if __name__ == "__main__":
    main()
