import argparse
import csv
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlsplit


def exercise(binary, profile, reference):
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp, 'ready')
        cfg = pathlib.Path(tmp, 'config.json')
        cfg.write_text(json.dumps({'schemaVersion': 1, 'profile': profile}))
        args = [binary, 'up', '--only', 'auth', '--project', 'demo-first', '--http-port', '0',
                '--firestore-port', '0', '--ready-file', str(ready), '--owner-stdin', '--config', str(cfg)]
        if reference:
            args.extend(['--auth-port', '0', '--ui-port', '0', '--eventarc-port', '0'])
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            for _ in range(200):
                if ready.exists():
                    break
                if child.poll() is not None:
                    raise AssertionError("Daemon exited early")
                time.sleep(.02)
            started = json.loads(ready.read_text())
            auth = started['environment']['FIREBASE_AUTH_EMULATOR_HOST']
            control = urlsplit(started['controlUrl']).netloc
            def request(host, method, path, body=None, token=None):
                headers = {'Content-Type': 'application/json'}
                if token:
                    headers['Authorization'] = 'Bearer ' + token
                data = json.dumps(body).encode() if body is not None else None
                req = urllib.request.Request('http://' + host + path, data, headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as response:
                    return response.code, json.load(response)
            def config(project, change=None):
                return request(auth, 'PATCH' if change is not None else 'GET', f'/emulator/v1/projects/{project}/config', change)
            dup = {'signIn': {'allowDuplicateEmails': True}}
            privacy = {'emailPrivacyConfig': {'enableImprovedEmailPrivacy': profile == 'emulator'}}
            baseline_privacy = {'emailPrivacyConfig': {'enableImprovedEmailPrivacy': profile == 'strict'}}
            result = []
            observed_rows = set()

            def observe(label, project, change=None):
                subject = "default" if project == "demo-first" else registration
                method = "PATCH" if change is not None else "GET"
                observed_rows.add((profile, subject, method))
                result.append((label, config(project, change)))

            registration = "unregistered"
            observe('default start', 'demo-first')
            observe('unregistered first read', 'demo-second')
            observe('unregistered write', 'demo-second', dup)
            observe('unregistered second read', 'demo-second')
            observe('default after unregistered', 'demo-first')
            observe('default write before session', 'demo-first', dup)
            created = request(control, 'POST', '/v1/sessions', {'project': 'demo-second'}, started['controlToken'])
            assert created[0] == 200, created
            registration = "registered"
            observe('default write before first named read', 'demo-first', {'signIn': {'allowDuplicateEmails': False}})
            observe('registered first read', 'demo-second')
            observe('default write after first named read', 'demo-first', privacy)
            observe('registered after default write', 'demo-second')
            observe('registered write', 'demo-second', {'signIn': {'allowDuplicateEmails': False}})
            observe('registered privacy write', 'demo-second', baseline_privacy)
            observe('registered sign-in write', 'demo-second', dup)
            observe('default after registered write', 'demo-first')
            observe('registered after own write', 'demo-second')
            return result, observed_rows
        finally:
            child.stdin.close()
            try:
                child.wait(6)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(6)


parser = argparse.ArgumentParser(description="Compare named Auth config sessions with the Rust daemon.")
parser.add_argument("native", type=pathlib.Path)
parser.add_argument("reference", type=pathlib.Path)
args = parser.parse_args()
table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/auth-project-config.tsv"
with table.open(newline="") as rows:
    expected_rows = {tuple(row) for row in list(csv.reader(rows, delimiter="\t"))[1:]}
for mode in ("emulator", "strict"):
    rust, reference_rows = exercise(args.reference.resolve(), mode, True)
    native, native_rows = exercise(args.native.resolve(), mode, False)
    assert rust == native, (mode, [(expected, actual) for expected, actual in zip(rust, native) if expected != actual])
    assert expected_rows.intersection(reference_rows) == {row for row in expected_rows if row[0] == mode}
    assert reference_rows == native_rows
    print(f"{mode}: {len(rust)} responses match")
