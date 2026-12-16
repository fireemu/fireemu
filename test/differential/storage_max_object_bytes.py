"""Compare Storage object-limit configuration and ordinary Firebase and JSON media uploads."""
import argparse
import csv
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


PROJECT = "demo-storage-object-limit"
BUCKET = f"{PROJECT}.appspot.com"
LIMIT_KEY = "storage.maxObjectBytes"
MAX_CONFIGURED_BYTES = 2143289343
PAYLOADS = {"empty": b"", "exact": b"abc", "above": b"abcd"}


def configuration(binary, config):
    outcome = subprocess.run(
        [binary, "config", "show", "--only", "storage", "--config", config, "--json"],
        text=True, capture_output=True, timeout=10,
    )
    if outcome.returncode:
        return next((line[line.index(LIMIT_KEY):] for line in outcome.stderr.splitlines() if LIMIT_KEY in line),
                    outcome.stderr.strip())
    rows = json.loads(outcome.stdout)
    return next((row for row in rows if row["key"] == LIMIT_KEY), None)


def launch_command(binary, config, ready, reference, only="storage"):
    command = [binary, "up", "--project", PROJECT, "--only", only, "--http-port", "0", "--storage-port", "0",
               "--firestore-port", "0", "--ui-port", "0", "--ready-file", ready, "--owner-stdin", "--config", config]
    if reference:
        command += ["--auth-port", "0", "--logging-port", "0", "--hub-port", "0", "--eventarc-port", "0"]
    return command


def startup_refusal(binary, config, reference):
    ready = config.parent / "invalid-ready.json"
    ready.unlink(missing_ok=True)
    outcome = subprocess.run(launch_command(binary, config, ready, reference), stdin=subprocess.DEVNULL,
                             text=True, capture_output=True, timeout=10)
    return outcome.returncode != 0, ready.exists(), LIMIT_KEY in outcome.stderr


def upload_cases(binary, config, profile, rows, reference):
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "storage": {"maxObjectBytes": 3}}))
    ready = config.parent / "ready.json"
    ready.unlink(missing_ok=True)
    command = launch_command(binary, config, ready, reference)
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 30
            while not ready.exists() and time.monotonic() < deadline:
                if child.poll() is not None:
                    raise AssertionError(child.returncode)
                time.sleep(.02)
            base = "http://" + json.loads(ready.read_text())["environment"]["FIREBASE_STORAGE_EMULATOR_HOST"]

            def request(path, payload=None):
                headers = {"Authorization": "Bearer owner", "Content-Type": "application/octet-stream"}
                req = urllib.request.Request(base + path, data=payload, headers=headers)
                try:
                    with urllib.request.urlopen(req, timeout=5) as response:
                        return response.status, response.read()
                except urllib.error.HTTPError as response:
                    return response.code, response.read()

            results = []
            for dialect, size in rows:
                name = f"{dialect}-{size}"
                objects = f"/v0/b/{BUCKET}/o" if dialect == "firebase" else f"/storage/v1/b/{BUCKET}/o"
                upload = f"{objects}?name=" if dialect == "firebase" else f"/upload{objects}?uploadType=media&name="
                assert request(upload + name, b"old")[0] == 200
                pre_status, before = request(f"{objects}/{name}")
                assert pre_status == 200, before
                status, response = request(upload + name, PAYLOADS[size])
                body = json.loads(response)
                shape = body if status != 200 else {key: body[key] for key in ("name", "bucket", "size", "contentType")}
                after_status, after = request(f"{objects}/{name}")
                assert after_status == 200, after
                media_status, media = request(f"{objects}/{name}?alt=media")
                assert media_status == 200, media
                unchanged = json.loads(before)["generation"] == json.loads(after)["generation"]
                probe = None
                if size == "above":
                    absent_name = name + "-new"
                    probe = (request(upload + absent_name, PAYLOADS[size])[0], request(f"{objects}/{absent_name}")[0])
                results.append((dialect, size, status, shape, media, unchanged, probe))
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
    native, rust = args.native.resolve(), args.reference.resolve()
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/storage-max-object-bytes.tsv"
    with table.open(newline="") as stream, tempfile.TemporaryDirectory() as directory:
        cases = list(csv.DictReader(stream, delimiter="\t"))
        config = pathlib.Path(directory, "fireemu.json")
        failures = []
        limits = [{}, *({"maxObjectBytes": value} for value in (1, 3, MAX_CONFIGURED_BYTES, 0, -1, 3.0, "3", None,
                                                               MAX_CONFIGURED_BYTES + 1, 2**64 - 1))]
        for settings in limits:
            config.write_text(json.dumps({"schemaVersion": 1, "storage": settings}))
            wanted, actual = configuration(rust, config), configuration(native, config)
            if actual != wanted:
                failures.append((settings, wanted, actual))
        for invalid in (0, MAX_CONFIGURED_BYTES + 1):
            config.write_text(json.dumps({"schemaVersion": 1, "storage": {"maxObjectBytes": invalid}}))
            expected = startup_refusal(rust, config, True)
            actual = startup_refusal(native, config, False)
            assert expected == (True, False, True), (invalid, expected)
            if actual != expected:
                failures.append(("startup", invalid, expected, actual))
        for profile in ("strict", "emulator"):
            rows = [(r["Dialect"], r["Size"]) for r in cases if r["Profile"] == profile]
            wanted = upload_cases(rust, config, profile, rows, True)
            actual = upload_cases(native, config, profile, rows, False)
            failures.extend((profile, pair) for pair in zip(wanted, actual) if pair[0] != pair[1])
        assert not failures, ("Storage discrepancies", failures)
        print(f"{len(limits)} configuration checks, 2 startup refusals, and {len(cases)} upload cases match")


if __name__ == "__main__":
    main()
