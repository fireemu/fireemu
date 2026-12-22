"""Compare GCS chunk replays and Content-Range diagnostics."""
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
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "storage": {"maxObjectBytes": 8}}))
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

            results = []
            offset = 2 if phase == "active" else 0
            if offset:
                results.append(put("bytes 0-1/4", b"ab"))
            if case == "full":
                results.extend([put("bytes 0-1/4", b"AB"), put("bytes */4"), fetch(),
                                put("bytes 2-3/4", b"cd")])
            elif case == "partial":
                results.extend([put("bytes 1-2/4", b"Xc"), put("bytes */4"), fetch(),
                                put("bytes 2-3/4", b"Yd")])
            else:
                invalid = {
                    "mismatch": ("bytes 2-3/4", b"X"),
                    "beyond": ("bytes 2-4/4", b"XYZ"),
                    "reversed": ("bytes 3-2/*", b""),
                    "overflow": ("bytes 0-18446744073709551615/*", b""),
                    "unit": ("items 2-3/4", b"XY"),
                    "escaped": ('bytes "2"-3/4', b"XY"),
                }
                results.extend([put(*invalid[case]), put("bytes */4"), fetch(),
                                put(f"bytes {offset}-3/4", b"abcd"[offset:])])
            results.append(fetch())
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
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-resumable-replays.tsv"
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
        print(f"{len(rows)} GCS resumable replay and range-diagnostic cases match")


if __name__ == "__main__":
    main()
