"""Compare ordinary local Auth account artifacts across the Rust and C CLIs."""

import argparse
from contextlib import contextmanager
import csv
import errno
import http.client
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
PROJECT = "demo-file-compat"
ROUTE = f"/identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts"
CLOCK = "2026-02-01T08:00:00.123456789Z"
ACCOUNT = {
    "localId": "ordinary-account", "email": "ordinary@example.test", "emailVerified": True,
    "displayName": "Ordinary account", "photoUrl": "https://example.test/photo",
}
HEADERS = {"Content-Type": "application/json", "Authorization": "Bearer owner"}


class AuthClient:
    """Send sequential account requests within one emulator process."""

    def __init__(self, address):
        assert address.startswith("127.0.0.1:"), "expected the loopback Auth endpoint"
        self.connection = http.client.HTTPConnection(address, timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.connection.close()

    def request(self, operation, body):
        return self.request_json_text(operation, json.dumps(body))

    def request_json_text(self, operation, text):
        self.connection.request("POST", ROUTE + operation, text, HEADERS)
        response = self.connection.getresponse()
        # Reading the full response lets http.client reuse the socket if the peer permits it.
        return response.status, json.loads(response.read())


def request(address, operation, body):
    with AuthClient(address) as client:
        return client.request(operation, body)


def request_json_text(address, operation, text):
    with AuthClient(address) as client:
        return client.request_json_text(operation, text)


def launch(binary, reference, config, ready, flags, portctl):
    command = [str(binary), "up", "--only", "auth", "--project", PROJECT, "--config", str(config),
               "--http-port", "$PORT" if portctl else "0", "--firestore-port", "0", "--ui-port", "0",
               "--owner-stdin", "--ready-file", str(ready), *flags]
    if reference:
        command += ["--auth-port", "0", "--hub-port", "0", "--logging-port", "0", "--eventarc-port", "0"]
    if not portctl:
        return command
    # Rust has a distinct Auth listener and must honor the port selected by the registry.
    if reference:
        command[command.index("--auth-port") + 1] = "$PORT"
        command[command.index("--http-port") + 1] = "0"
    launcher = ("import os,sys; from pathlib import Path;"
                " Path(sys.argv[1]).write_text(str(os.getpid()));"
                " args=[os.environ['PORT'] if arg=='$PORT' else arg for arg in sys.argv[2:]];"
                " os.execv(args[0],args)")
    return [sys.executable, str(portctl), "run", "--service", "cli-auth-artifact-probe",
            "--range", "24100-24299", "--random", "--", sys.executable, "-c", launcher, str(ready.with_suffix(".pid")), *command]


@contextmanager
def running(binary, reference, config, flags, portctl, *, stop_signal=None, exit_codes=(0,), killed=False):
    root = config.parent
    ready, log = root / "ready.json", root / "daemon.log"
    with log.open("wb") as diagnostic:
        command = launch(binary, reference, config, ready, flags, portctl)
        child = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=diagnostic,
                                 stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 10
            while not ready.exists():
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(log.read_text())
                time.sleep(0.02)
            yield json.loads(ready.read_text())["environment"]["FIREBASE_AUTH_EMULATOR_HOST"]
            if stop_signal is not None:
                actual_pid = int(ready.with_suffix(".pid").read_text()) if portctl else child.pid
                os.kill(actual_pid, stop_signal)
                child.wait(timeout=5)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
        if child.returncode not in exit_codes:
            raise AssertionError((child.returncode, log.read_text()))
        if killed:
            ready.unlink(missing_ok=True)
        else:
            if ready.exists():
                raise AssertionError(log.read_text())


def artifact(path):
    return {file.relative_to(path).as_posix(): json.loads(file.read_text())
            for file in path.rglob("*.json")}


def roundtrip(root, profile, reference, native, portctl):
    config = root / "fireemu.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": CLOCK}}))
    initial = {}
    for binary, rust, name in ((reference, True, "rust"), (native, False, "native")):
        out = root / name
        with running(binary, rust, config, ["--export-on-exit", str(out)], portctl) as address:
            assert not out.exists()
            status, body = request(address, ":batchCreate", {"users": [ACCOUNT]})
            assert status == 200 and "error" not in body, body
        initial[name] = artifact(out)
    assert initial["rust"] == initial["native"], (initial["rust"], initial["native"])
    for binary, rust, source in ((reference, True, "native"), (native, False, "rust")):
        out = root / f"from-{source}"
        with running(binary, rust, config, ["--import", str(root / source), "--export-on-exit", str(out)], portctl) as address:
            status, body = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
            assert status == 200 and len(body["users"]) == 1, body
            for key, value in ACCOUNT.items():
                assert body["users"][0][key] == value, key
        assert artifact(out) == initial[source]
        assert artifact(root / source) == initial[source]
    return initial


def matrix_case(root, case, binaries, portctl, expected):
    source = root / "input"
    source_name = case["Source"]
    shutil.copytree(root / ("native" if source_name == "Native" else "rust"), source)
    if source_name == "Unsupported":
        manifest = source / "firebase-export-metadata.json"
        data = json.loads(manifest.read_text())
        data["dataconnect"] = {"version": "15.28.2", "path": "dataconnect_export"}
        manifest.write_text(json.dumps(data))
    if source_name == "Malformed":
        (source / "auth_export/accounts.json").write_text("{broken")
    original = {file.relative_to(source): file.read_bytes() for file in source.rglob("*") if file.is_file()}
    out = root / "matrix-output"
    if case["Destination"] == "Occupied":
        out.mkdir()
        (out / "fixture.txt").write_text("preserve this fixture")
    flags = ["--import", str(source)]
    if case["Destination"] != "Absent":
        flags.extend(["--export-on-exit", str(out)])
    config = root / "fireemu.json"
    if case["Lifecycle"] == "StartupRefusal":
        # These cases establish the native slice boundary and never rewrite the fixture.
        ready = root / "ready.json"
        result = subprocess.run(launch(binaries[1], False, config, ready, flags, portctl),
                                cwd=root, input=b"", capture_output=True, timeout=10)
        if result.returncode not in (1, 2) or ready.exists():
            raise AssertionError(result.stderr.decode())
        if out.exists():
            assert list(out.iterdir()) == [out / "fixture.txt"]
            assert (out / "fixture.txt").read_text() == "preserve this fixture"
    else:
        stop_with_term = case["Lifecycle"] == "Term"
        for binary, reference in ((binaries[0], True), (binaries[1], False)):
            with running(binary, reference, config, flags, portctl,
                         stop_signal=signal.SIGTERM if stop_with_term else None) as address:
                status, response = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
                assert status == 200 and response["users"][0]["email"] == ACCOUNT["email"], status
            if case["Destination"] == "Fresh":
                assert artifact(out) == expected
                shutil.rmtree(out)
            else:
                assert not out.exists()
    assert {rel: (source / rel).read_bytes() for rel in original} == original
    shutil.rmtree(source)
    if out.exists():
        shutil.rmtree(out)



def persisted_case(root, index, case, binary, rust, portctl, initial):
    profile = case["Profile"].lower()
    destination, shutdown = case["Destination"], case["Shutdown"]
    base = root / f"persist-{index}-{'rust' if rust else 'native'}"
    base.mkdir()
    config = base / "fireemu.json"
    config.write_text(json.dumps({"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": CLOCK}}))
    relative = "parents/parent/persisted" if destination == "NestedMissing" else "persisted"
    path = base / relative
    if destination == "Existing":
        shutil.copytree(root / "rust", path)
    if destination == "Empty":
        path.mkdir()
    flags = ["--import", relative, "--export-on-exit"]
    if case["Form"] == "Explicit":
        flags.append(f"./{relative}")
    if shutdown == "KillThenRetry":
        with running(binary, rust, config, flags, portctl, stop_signal=signal.SIGKILL, exit_codes=(-9, 137, 247),
                     killed=True) as address:
            status, body = request(address, ":batchCreate", {"allowOverwrite": True, "users": [ACCOUNT | {"displayName": "Lost on signal"}]})
            assert status == 200 and "error" not in body
        assert artifact(path) == initial
        assert not list(base.glob(".femu-auth-artifact-*"))

    with running(binary, rust, config, flags, portctl,
                 stop_signal=signal.SIGTERM if shutdown == "Term" else None) as address:
        if destination == "Existing":
            assert artifact(path) == initial
            status, body = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
            assert status == 200 and body["users"][0]["displayName"] == ACCOUNT["displayName"]
        else:
            assert not artifact(path)
            if destination == "NestedMissing":
                assert not (base / "parents").exists()
        after = ACCOUNT | {"displayName": "Persisted update"}
        status, body = request(address, ":batchCreate", {"allowOverwrite": True, "users": [after]})
        assert status == 200 and "error" not in body
        if destination == "Existing":
            assert artifact(path) == initial
    result = artifact(path)
    user = result["auth_export/accounts.json"]["users"][0]
    assert user["displayName"] == "Persisted update"
    with running(binary, rust, config, ["--import", relative], portctl) as address:
        status, body = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
        assert status == 200 and body["users"][0]["displayName"] == "Persisted update"
    return result


def write_config(path, profile, override=None):
    config = {"schemaVersion": 1, "profile": profile, "daemon": {"clockStart": CLOCK}}
    if override is not None:
        config["auth"] = {"improvedEmailPrivacy": override}
    path.write_text(json.dumps(config))


def project_config(address, update=None):
    path = f"/emulator/v1/projects/{PROJECT}/config"
    connection = http.client.HTTPConnection(address, timeout=5)
    try:
        connection.request("PATCH" if update else "GET", path, json.dumps(update) if update else None, HEADERS)
        response = connection.getresponse()
        assert response.status == 200, response.status
        return json.loads(response.read())
    finally:
        connection.close()


def privacy_roundtrip(root, reference, native, portctl):
    config = root / "privacy.json"
    profiles = ("strict", "emulator")
    for source_profile, target_profile in (profiles, profiles[::-1]):
        for original in (True, False):
            source = root / f"from-{source_profile}-{original}"
            write_config(config, source_profile, original)
            for binary, rust in ((reference, True), (native, False)):
                with running(binary, rust, config, ["--export-on-exit", str(source)], portctl) as address:
                    assert project_config(address)["emailPrivacyConfig"]["enableImprovedEmailPrivacy"] is original
                source_artifact = artifact(source)
                assert source_artifact["auth_export/accounts.json"]["users"] == []
                assert source_artifact["auth_export/config.json"]["emailPrivacyConfig"]["enableImprovedEmailPrivacy"] is original
                if rust:
                    initial = source_artifact
                    source.rename(root / "rust-privacy")
                else:
                    assert source_artifact == initial
            shutil.rmtree(source)
            (root / "rust-privacy").rename(source)
            for override in (None, not original):
                expected_value = original if override is None else override
                write_config(config, target_profile, override)
                outputs = []
                for binary, rust in ((reference, True), (native, False)):
                    out = root / "privacy-output"
                    with running(binary, rust, config, ["--import", str(source), "--export-on-exit", str(out)], portctl) as address:
                        assert project_config(address)["emailPrivacyConfig"]["enableImprovedEmailPrivacy"] is expected_value
                    exported = artifact(out)
                    assert exported["auth_export/config.json"]["emailPrivacyConfig"]["enableImprovedEmailPrivacy"] is expected_value
                    outputs.append(exported)
                    shutil.rmtree(out)
                assert outputs[0] == outputs[1]


def publication_failures(root, native, portctl):
    config = root / "failures.json"
    write_config(config, "emulator")
    destination = root / "arrived"
    with running(native, False, config, ["--export-on-exit", str(destination)], portctl, exit_codes=(1,)):
        destination.mkdir()
        (destination / "sentinel").write_text("untouched")
    assert list(destination.iterdir()) == [destination / "sentinel"]
    assert (destination / "sentinel").read_text() == "untouched"
    log = (root / "daemon.log").read_text()
    assert str(destination) in log and os.strerror(errno.EEXIST) in log

    source = root / "emulator/rust"
    original = artifact(source)
    blocked = root / "read-only"
    blocked.mkdir()
    previous = blocked / "previous"
    shutil.copytree(source, previous)
    if os.geteuid() != 0:
        try:
            with running(native, False, config, ["--import", str(previous), "--export-on-exit"], portctl, exit_codes=(1,)):
                blocked.chmod(0o500)
            assert artifact(previous) == original
            assert list(blocked.iterdir()) == [previous]
            log = (root / "daemon.log").read_text()
            assert str(previous) in log and os.strerror(errno.EACCES) in log
        finally:
            blocked.chmod(0o700)
    with running(native, False, config, ["--import", str(previous), "--export-on-exit"], portctl, exit_codes=(1,)) as address:
        connection = http.client.HTTPConnection(address, timeout=5)
        try:
            route = f"/identitytoolkit.googleapis.com/admin/v2/projects/{PROJECT}/config?updateMask=authorizedDomains"
            connection.request("PATCH", route, json.dumps({"authorizedDomains": ["example.test"]}), HEADERS)
            response = connection.getresponse()
            assert response.status == 200 and json.loads(response.read())["authorizedDomains"] == ["example.test"]
        finally:
            connection.close()
    assert artifact(previous) == original
    log = (root / "daemon.log").read_text()
    assert str(previous) in log and "unsupported Auth project settings edited during the run" in log




def existing_account_and_cleanup(root, native, portctl, reference=None):
    config = root / "existing-account.json"
    write_config(config, "emulator")
    source = root / "emulator/rust"
    invalid = root / "invalid-existing"
    shutil.copytree(source, invalid)
    accounts = invalid / "auth_export/accounts.json"
    file = json.loads(accounts.read_text())
    file["users"][0]["passwordHash"] = "synthetic-unsupported-field"
    accounts.write_text(json.dumps(file))
    original = artifact(invalid)
    ready = root / "rejected-existing-ready.json"
    command = launch(native, False, config, ready, ["--export-on-exit", str(invalid)], portctl)
    result = subprocess.run(command, cwd=root, input=b"", capture_output=True, timeout=10)
    if result.returncode == 0 or ready.exists():
        raise AssertionError("Expected startup rejection without a ready file")
    assert str(invalid).encode() in result.stderr
    assert artifact(invalid) == original

    if os.geteuid() != 0:
        cleanup_denied_case(root, native, False, config, source, portctl, writable_child=False)
        after_partial = cleanup_denied_case(root, native, False, config, source, portctl, writable_child=True)
        assert set(after_partial) == {"firebase-export-metadata.json"}
        if reference is not None:
            cleanup_denied_case(root, reference, True, config, source, portctl, writable_child=False)
            cleanup_denied_case(root, reference, True, config, source, portctl, writable_child=True)


def cleanup_denied_case(root, binary, reference, config, source, portctl, writable_child):
    with tempfile.TemporaryDirectory(prefix="auth-displaced-", dir=root) as scratch:
        case = Path(scratch)
        output = case / "output"
        shutil.copytree(source, output)
        readonly = output if writable_child else output / "auth_export"
        readonly.chmod(0o500)
        try:
            with running(binary, reference, config, ["--import", str(output), "--export-on-exit"], portctl,
                         exit_codes=(1,)) as address:
                status, body = request(address, ":batchCreate", {
                    "allowOverwrite": True, "users": [ACCOUNT | {"displayName": "New complete account"}],
                })
                assert status == 200 and "error" not in body
            diagnostic = (root / "daemon.log").read_text()
            message = "cannot remove the displaced export target" if reference else "cannot remove the displaced Auth artifact"
            assert str(output) in diagnostic and message in diagnostic
            assert os.strerror(errno.EACCES) in diagnostic
            exported = artifact(output)
            assert exported["auth_export/accounts.json"]["users"][0]["displayName"] == "New complete account"
            assert set(exported) == set(artifact(source))
            displaced, = (path for path in case.iterdir() if path != output)
            residual = artifact(displaced)
            original = artifact(source)
            assert all(key in original and original[key] == value for key, value in residual.items())
            if not reference and not writable_child:
                assert residual == original
            return residual
        finally:
            for path in case.rglob("*"):
                if path.is_dir():
                    path.chmod(0o700)


def partial_write_failure(root, native, portctl):
    # Set a per-file limit in the daemon only. Its HTTP response and diagnostics use sockets and pipes.
    config = root / "limited.json"
    write_config(config, "emulator")
    prior = root / "partial-existing"
    shutil.copytree(root / "emulator/rust", prior)
    original = artifact(prior)
    selected_port = root / "limited-port"
    command = [str(native), "up", "--only", "auth", "--project", PROJECT, "--config", str(config),
               "--http-port", "$PORT", "--firestore-port", "0", "--owner-stdin",
               "--import", str(prior), "--export-on-exit", str(prior)]
    launcher = ("import os,resource,signal,socket,sys; from pathlib import Path;"
                " listener=socket.socket() if 'PORT' not in os.environ else None;"
                " listener.bind(('127.0.0.1',0)) if listener else None;"
                " port=str(listener.getsockname()[1]) if listener else os.environ['PORT'];"
                " listener.close() if listener else None;"
                " Path(sys.argv[1]).write_text(port);"
                " resource.setrlimit(resource.RLIMIT_FSIZE,(512,512));"
                " signal.signal(signal.SIGXFSZ,signal.SIG_IGN);"
                " args=[port if arg=='$PORT' else arg for arg in sys.argv[2:]]; os.execv(args[0],args)")
    command = [sys.executable, "-c", launcher, str(selected_port), *command]
    if portctl:
        command = [sys.executable, str(portctl), "run", "--service", "cli-auth-artifact-probe",
                   "--range", "24100-24299", "--random", "--", *command]
    child = subprocess.Popen(command, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and child.poll() is None:
            port = selected_port.read_text() if selected_port.exists() else ""
            if port:
                try:
                    address = f"127.0.0.1:{port}"
                    status, body = request(address, ":lookup", {"localId": [ACCOUNT["localId"]]})
                except ConnectionRefusedError:
                    pass
                else:
                    assert status == 200 and body["users"][0]["displayName"] == ACCOUNT["displayName"]
                    break
            time.sleep(0.02)
        else:
            raise AssertionError("limited daemon failed to start")
        status, body = request(address, ":batchCreate", {
            "allowOverwrite": True, "users": [ACCOUNT | {"displayName": "x" * 750}],
        })
        assert status == 200 and "error" not in body
        output, _ = child.communicate(b"", timeout=8)
        if child.returncode != 1 or str(prior).encode() not in output or os.strerror(errno.EFBIG).encode() not in output:
            raise AssertionError(output)
        assert artifact(prior) == original
        assert not list(root.glob(".femu-auth-artifact-*"))
    finally:
        if child.poll() is None:
            try:
                child.communicate(b"", timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--native-only", action="store_true", help="Run publication fixtures without the reference binary")
    parser.add_argument("--native", type=Path, required=True)
    parser.add_argument("--portctl", type=Path)
    args = parser.parse_args()
    if not args.native_only and args.reference is None:
        parser.error("--reference is required outside native-only mode")
    with (ROOT / "verification/pict/cli-auth-file-roundtrip.tsv").open() as table:
        cases = list(csv.DictReader(table, delimiter="\t"))
    with (ROOT / "verification/pict/cli-auth-artifact-replacement.tsv").open() as table:
        replacements = list(csv.DictReader(table, delimiter="\t"))
    with tempfile.TemporaryDirectory(prefix="auth-cli-file-roundtrip-") as scratch:
        root = Path(scratch)
        for profile in ("emulator", "strict"):
            directory = root / profile
            directory.mkdir()
            native = args.native.resolve()
            if args.native_only:
                config = directory / "fireemu.json"
                write_config(config, profile)
                seed = directory / "rust"
                with running(native, False, config, ["--export-on-exit", str(seed)], args.portctl) as address:
                    assert not seed.exists()
                    status, body = request(address, ":batchCreate", {"users": [ACCOUNT]})
                    assert status == 200 and "error" not in body
                initial = artifact(seed)
                assert initial["auth_export/accounts.json"]["users"][0]["localId"] == ACCOUNT["localId"]
                engines = ((native, False),)
            else:
                reference = args.reference.resolve()
                engines = ((reference, True), (native, False))
                initial = roundtrip(directory, profile, reference, native, args.portctl)["rust"]
                for case in cases:
                    if case["Profile"].lower() == profile:
                        matrix_case(directory, case, (reference, native), args.portctl, initial)
            tenants = directory / "tenants"
            shutil.copytree(directory / "rust", tenants)
            for tenant in ("alpha-one", "beta"):
                user = initial["auth_export/accounts.json"]["users"][0] | {"displayName": tenant}
                if tenant == "alpha-one":
                    user["tenantId"] = tenant
                (tenants / "auth_export" / f"accounts-{tenant}.json").write_text(json.dumps({"users": [user]}))
            with running(native, False, directory / "fireemu.json", ["--import", str(tenants)], args.portctl) as address:
                for tenant in ("alpha-one", "beta", None):
                    route = ROUTE.replace("/accounts", f"/tenants/{tenant}/accounts") if tenant else ROUTE
                    with AuthClient(address) as client:
                        client.connection.request("POST", route + ":lookup", json.dumps({"localId": [ACCOUNT["localId"]]}), HEADERS)
                        response = client.connection.getresponse()
                        body = json.loads(response.read())
                        assert response.status == 200 and body["users"][0]["displayName"] == (tenant or ACCOUNT["displayName"]), body
            config = directory / "fireemu.json"
            before = {file: file.read_bytes() for file in (tenants / "auth_export").iterdir()}
            for selection in ("auth", "auth,firestore"):
                command = launch(native, False, config, directory / "tenant-ready.json",
                                 ["--import", str(tenants), "--export-on-exit"], args.portctl)
                command[command.index("--only") + 1] = selection
                result = subprocess.run(command, input=b"", capture_output=True, timeout=10)
                assert result.returncode and b"tenant" in result.stderr.replace(str(tenants).encode(), b""), result
                assert all(file.read_bytes() == data for file, data in before.items())
            with (tenants / "auth_export/accounts-big.json").open("wb") as oversized:
                oversized.truncate(67108865)
            command = launch(native, False, config, directory / "tenant-ready.json", ["--import", str(tenants)], args.portctl)
            result = subprocess.run(command, input=b"", capture_output=True, timeout=10)
            assert result.returncode and b"accounts-big.json" in result.stderr and b"67108864" in result.stderr, result
            for index, case in enumerate(replacements, 1):
                if case["Profile"].lower() != profile:
                    continue
                result = [persisted_case(directory, index, case, binary, rust, args.portctl, initial)
                          for binary, rust in engines]
                if not args.native_only:
                    assert result[0] == result[1], case
        if not args.native_only:
            privacy_roundtrip(root, reference, native, args.portctl)
        publication_failures(root, native, args.portctl)
        partial_write_failure(root, native, args.portctl)
        existing_account_and_cleanup(root, native, args.portctl, None if args.native_only else reference)
    if args.native_only:
        print(f"Native Auth publication passed in both profiles, {len(replacements)} replacement rows and failure checks")
    else:
        print(f"Auth artifacts match in both profiles, {len(cases) + len(replacements)} PICT rows and settings/failure checks passed")



if __name__ == "__main__":
    main()
