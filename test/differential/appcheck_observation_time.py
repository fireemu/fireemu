"""Compare App Check metadata through public exchange and management routes."""
import argparse
import csv
import hashlib
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.request
import uuid
from contextlib import contextmanager
from urllib.error import HTTPError
from urllib.parse import urlsplit


PROJECT = "demo-appcheck-metadata"
APP = "1:123:web:abc"
SECRET = "abcdef01-2345-4678-9abc-def012345678"
DEBUG_TOKENS = f"/emulator/v1/projects/{PROJECT}/apps/{APP}/debugTokens"
EXCHANGE = f"/v1/projects/{PROJECT}/apps/{APP}:exchangeDebugToken"
OBSERVATIONS = "/v1/sessions/default/appCheck/observations"


@contextmanager
def daemon(binary, stamp, reference, *, enabled=True, static_digests=(), extra_apps=(), firestore_mode=None):
    with tempfile.TemporaryDirectory() as tmp:
        ready = pathlib.Path(tmp, "ready")
        config = pathlib.Path(tmp, "config.json")
        config.write_text(json.dumps({
            "schemaVersion": 1,
            "profile": "emulator",
            "daemon": {"clockStart": stamp},
            "appCheck": {"enabled": enabled, **({"services": {"firestore": firestore_mode}} if firestore_mode else {}), "apps": [
                {"projectId": PROJECT, "projectNumber": "123", "appId": APP, "enabled": True,
                 "debugTokenSha256": list(static_digests)}, *extra_apps
            ] if enabled else []},
        }))
        products = "appcheck,firestore" if firestore_mode else "appcheck"
        args = [binary, "up", "--only", products, "--project", PROJECT, "--http-port", "0",
                "--firestore-port", "0", "--ready-file", ready, "--owner-stdin", "--config", config]
        if reference:
            args.extend(["--auth-port", "0", "--ui-port", "0", "--eventarc-port", "0"])
        child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            # Explicitly enabled App Check generates its signing key before readiness.
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if ready.exists():
                    break
                assert child.poll() is None, child.returncode
                time.sleep(.02)
            assert ready.exists(), f"{binary} did not publish readiness"
            startup = json.loads(ready.read_text())
            base = "http://" + urlsplit(startup["controlUrl"]).netloc

            def request(path, *, body=None, control=False, method=None, cache_header=False):
                headers = {"Content-Type": "application/json"}
                if control:
                    headers["Authorization"] = "Bearer " + startup["controlToken"]
                data = json.dumps(body).encode() if body is not None else None
                req = urllib.request.Request(base + path, data, headers, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=10) as response:
                        result = response.status, json.load(response)
                        return (*result, response.headers.get("Cache-Control")) if cache_header else result
                except HTTPError as response:
                    result = response.code, json.load(response)
                    return (*result, response.headers.get("Cache-Control")) if cache_header else result

            if firestore_mode:
                yield request, startup["environment"]["FIRESTORE_EMULATOR_HOST"]
            else:
                yield request
        finally:
            child.stdin.close()
            try:
                child.wait(6)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(6)


def exercise(binary, stamp, reference):
    with daemon(binary, stamp, reference) as request:
        status, created = request(DEBUG_TOKENS, body={"debugToken": SECRET}, control=True)
        assert status == 200
        status, exchange = request(EXCHANGE, body={"debugToken": SECRET})
        assert status == 200 and exchange["token"]
        status, body = request(OBSERVATIONS, control=True)
        assert status == 200
        observations = body["observations"]
        assert len(observations) == 1, observations
        observation = observations[0]
        assert (observation["operation"], observation["appId"], observation["admitted"]) == (
            "exchangeDebugToken", APP, True
        ), observation
        return observation["at"], created["createdAt"]


def observation_methods(request, availability):
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/appcheck-observation-method.tsv"
    with table.open(newline="") as stream:
        rows = [row for row in csv.DictReader(stream, delimiter="\t") if row["Availability"] == availability]
    results = {}
    for row in rows:
        control = row["Control"] == "Authorized"
        method = row["Method"]
        status, body, header = request(OBSERVATIONS, control=control, method=method,
                                       body={} if method == "POST" else None, cache_header=True)
        if not control and status == 403:
            # The existing native and reference error envelopes differ for missing credentials.
            body = body["error"]["message"]
        results[f"{availability} {row['Control']} {method}"] = (status, body, header)
    # A nonexistent session is still diagnosed before the HTTP method.
    missing = OBSERVATIONS.replace("/default/", "/missing/")
    status, _, header = request(missing, control=True, method="POST", body={}, cache_header=True)
    assert status == 404
    results[f"{availability} absent session"] = (status, header)
    for length in (128, 129, 1024):
        unknown = OBSERVATIONS.replace("default", "a" * length)
        result = request(unknown, control=True, cache_header=True)
        assert result[0] == 404 and result[2] == "no-store", result
        results[f"{availability} absent session of {length} bytes"] = result
    return results


def management(binary, reference):
    stamp = "2026-02-01T08:00:00Z"
    with daemon(binary, stamp, reference) as request:
        registration = request(DEBUG_TOKENS, body={"debugToken": SECRET, "displayName": "Local testing"}, control=True)
        status, entry = registration
        assert status == 200, entry
        listed = request(DEBUG_TOKENS, control=True)
        metadata = {key: value for key, value in entry.items() if key != "debugToken"}
        assert listed == (200, {"debugTokens": [metadata]}), listed
        status, exchange = request(EXCHANGE, body={"debugToken": SECRET})
        assert status == 200 and exchange["token"]
        observations = request(OBSERVATIONS, control=True)
        assert observations[0] == 200 and len(observations[1]["observations"]) == 1, observations
        token_id = entry["tokenId"]
        deleted = request(f"{DEBUG_TOKENS}/{token_id}", method="DELETE", control=True)
        assert deleted == (200, {"deleted": True, "tokenId": token_id}), deleted
        remaining = request(DEBUG_TOKENS, control=True)
        assert remaining == (200, {"debugTokens": []}), remaining
        method_responses = observation_methods(request, "Enabled")
    with daemon(binary, stamp, reference, enabled=False) as request:
        assert request(OBSERVATIONS)[0] == 403
        disabled = request(OBSERVATIONS, control=True)
        method_responses.update(observation_methods(request, "Disabled"))
    return {
        "registration": registration, "listing": listed, "observations": observations,
        "delete": deleted, "listing after delete": remaining, "observations when disabled": disabled,
        **method_responses,
    }


def ordered_management(binary, reference):
    stamp = "2026-02-01T08:00:00Z"
    fixed = "11234567-89ab-4def-8123-456789abcdef"
    supplied = [SECRET, "22234567-89ab-4def-8123-456789abcdef", "33234567-89ab-4def-8123-456789abcdef"]
    fixed_digest = hashlib.sha256(fixed.encode()).hexdigest()
    with daemon(binary, stamp, reference, static_digests=[fixed_digest]) as request:
        def exchange(secret):
            status, response = request(EXCHANGE, body={"debugToken": secret})
            assert status == 200 and response["token"]

        def create(display_name, secret=None):
            body = {"displayName": display_name}
            body.update({"generate": True} if secret is None else {"debugToken": secret})
            status, row = request(DEBUG_TOKENS, body=body, control=True)
            assert status == 200 and row["displayName"] == display_name, (status, row)
            returned_secret = row.pop("debugToken")
            parsed = uuid.UUID(returned_secret)
            assert parsed.variant == uuid.RFC_4122 and parsed.version == 4 and str(parsed) == returned_secret
            assert row["digestPrefix"] == hashlib.sha256(returned_secret.encode()).hexdigest()[:8]
            if secret is None:
                exchange(returned_secret)
            else:
                assert returned_secret == secret
            assert set(row) == {"createdAt", "digestPrefix", "displayName", "tokenId"}
            return row

        def listed(expected):
            status, response = request(DEBUG_TOKENS, control=True)
            assert status == 200 and response == {"debugTokens": expected}, (status, response)
            return response

        exchange(fixed)
        initial = listed([])
        first = create("Zulu", supplied[0])
        generated = create("Alpha")
        third = create("München", supplied[1])
        all_rows = listed([first, generated, third])
        generated_id = generated["tokenId"]
        deleted = request(f"{DEBUG_TOKENS}/{generated_id}", method="DELETE", control=True)
        assert deleted == (200, {"deleted": True, "tokenId": generated_id}), deleted
        remaining = listed([first, third])
        exchange(fixed)
        fourth = create("After delete", supplied[2])
        readded = listed([first, third, fourth])
        assert [row["tokenId"] for row in (first, generated, third, fourth)] == ["dbg-1", "dbg-2", "dbg-3", "dbg-4"]
        # The prefix is checked against each implementation's freshly generated UUID above.
        all_rows["debugTokens"][1]["digestPrefix"] = "<generated>"
        return {"static-only list": initial, "ordered list": all_rows, "middle delete": deleted,
                "remaining list": remaining, "list after new registration": readded}


def named_sessions(binary, reference):
    stamp = "2026-02-01T08:00:00Z"
    other_project = "demo-appcheck-second"
    other_app = "1:456:web:def"
    name = "test-run-two"
    scope = f"/v1/sessions/{name}"
    named_observations = f"{scope}/appCheck/observations"
    named_tokens = f"/emulator/v1/projects/{other_project}/apps/{other_app}/debugTokens"
    fixed_secret = "11234567-89ab-4def-8123-456789abcdef"
    digest = hashlib.sha256(fixed_secret.encode()).hexdigest()
    apps = [{"projectId": other_project, "projectNumber": "456", "appId": other_app, "enabled": True,
             "debugTokenSha256": [digest]}]
    with daemon(binary, stamp, reference, extra_apps=apps) as request:
        def control(path, *, body=None, method=None):
            return request(path, control=True, body=body, method=method)

        def exchange(project, app, secret=SECRET):
            status, payload = request(f"/v1/projects/{project}/apps/{app}:exchangeDebugToken",
                                      body={"debugToken": secret})
            assert status == 200 and payload["token"]

        def clock(path):
            status, payload = control(path)
            assert status == 200, (path, payload)
            return payload["clock"]

        def create():
            response = control("/v1/sessions", body={"name": name, "project": other_project})
            assert response[0] == 200, response
            return response

        assert control(named_tokens, body={"debugToken": SECRET})[0] == 200
        exchange(other_project, other_app)
        before_creation = control(named_observations)
        created = create()
        named_tokens_created = control(named_tokens)
        assert control(DEBUG_TOKENS, body={"debugToken": SECRET})[0] == 200
        exchange(PROJECT, APP)
        default_before = control(OBSERVATIONS)
        named_before = control(named_observations)
        first_clocks = (clock("/v1/sessions/default"), clock(scope))
        assert first_clocks[0] == first_clocks[1] and first_clocks[0]["clock"] == stamp
        advance_status, advance = control("/v1/sessions/default/clock:advance", body={"seconds": 9})
        assert advance_status == 200, advance
        exchange(other_project, other_app)
        named_after = control(named_observations)
        default_after = control(OBSERVATIONS)
        next_clocks = (clock("/v1/sessions/default"), clock(scope))
        assert next_clocks[0] == next_clocks[1] and next_clocks[0]["clock"] == "2026-02-01T08:00:09Z"
        deleted = control(scope, method="DELETE")
        after_deleted = control(named_observations)
        recreated = create()
        after_recreate = control(named_observations)
        named_tokens_recreated = control(named_tokens)
        exchange(other_project, other_app, fixed_secret)
        default_last = control(OBSERVATIONS)
    with daemon(binary, stamp, reference, enabled=False) as request:
        opened_disabled = request("/v1/sessions", control=True, body={"name": name, "project": other_project})
        assert opened_disabled[0] == 200, opened_disabled
        disabled_named = request(named_observations, control=True)
    return {
        "before creation": before_creation, "create": created,
        "default observations before": default_before, "named observations before": named_before,
        "starting clocks": first_clocks, "named observations after": named_after,
        "default observations after": default_after, "clocks after advance": next_clocks,
        "delete": deleted, "after delete": after_deleted, "recreate": recreated,
        "after recreate": after_recreate, "default observations after lifecycle": default_last,
        "dynamic registrations on create": named_tokens_created,
        "dynamic registrations after recreate": named_tokens_recreated,
        "named observations with App Check disabled": disabled_named,
    }


def scoped_reset(binary, reference):
    other_project = "demo-appcheck-reset"
    other_app = "1:456:web:reset"
    app = {"projectId": other_project, "projectNumber": "456", "appId": other_app, "enabled": True}
    named = "/v1/sessions/appcheck-reset"
    default = "/v1/sessions/default"
    subjects = [(default, PROJECT, APP), (named, other_project, other_app)]
    with daemon(binary, "2026-02-01T08:00:00Z", reference, extra_apps=[app]) as request:
        assert request("/v1/sessions", control=True, body={"project": other_project, "name": "appcheck-reset"})[0] == 200

        def invoke(project, app_id):
            result = request(f"/v1/projects/{project}/apps/{app_id}:exchangeDebugToken", body={"debugToken": SECRET})
            assert result[0] == 200 and result[1]["token"]

        def observations():
            return [request(f"{session}/appCheck/observations", control=True, cache_header=True)
                    for session, _, _ in subjects]

        for _, project, app_id in subjects:
            path = f"/emulator/v1/projects/{project}/apps/{app_id}/debugTokens"
            assert request(path, control=True, body={"debugToken": SECRET})[0] == 200
            invoke(project, app_id)
        before = observations()
        assert request(f"{named}/reset", control=True, body={})[0] == 200
        after_named = observations()
        invoke(other_project, other_app)
        before_default = observations()
        assert request(f"{default}/reset", control=True, body={})[0] == 200
        after_default = observations()
        invoke(PROJECT, APP)
        after_exchange = observations()
        return dict(zip(("before reset", "after named reset", "repopulated named", "after default reset",
                         "repopulated default"), (before, after_named, before_default, after_default, after_exchange)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    parser.add_argument("--management", action="store_true", help="compare management lifecycle metadata")
    parser.add_argument("--sessions", action="store_true", help="compare named-session observations and clocks")
    parser.add_argument("--reset", action="store_true", help="compare scoped reset and observation cache headers")
    args = parser.parse_args()
    if args.reset:
        rust = scoped_reset(args.reference.resolve(), True)
        native = scoped_reset(args.native.resolve(), False)
        failures = [(name, expected, native[name]) for name, expected in rust.items() if native[name] != expected]
        assert not failures, ("case, Rust, C", failures)
        print(f"{len(rust) * 2} App Check scoped observations and cache headers match")
        return
    if args.sessions:
        rust = named_sessions(args.reference.resolve(), True)
        native = named_sessions(args.native.resolve(), False)
        failures = [(name, expected, native[name]) for name, expected in rust.items() if native[name] != expected]
        assert not failures, ("case, Rust, C", failures)
        print(f"{len(rust)} App Check named-session checks match")
        return
    if args.management:
        rust = management(args.reference.resolve(), True)
        native = management(args.native.resolve(), False)
        rust.update(ordered_management(args.reference.resolve(), True))
        native.update(ordered_management(args.native.resolve(), False))
        failures = [(name, expected, native[name]) for name, expected in rust.items() if native[name] != expected]
        assert not failures, ("route, Rust, C", failures)
        print(f"{len(rust)} App Check management responses match")
        return
    failures = []
    for fraction in ("", ".125000000", ".000000001"):
        stamp = f"2026-02-01T08:00:00{fraction}Z"
        rust = exercise(args.reference.resolve(), stamp, True)
        native = exercise(args.native.resolve(), stamp, False)
        assert rust == (stamp, stamp), ("Rust", rust, stamp)
        if native != rust:
            failures.append((stamp, rust, native))
        else:
            print(f"{stamp}: observation at and debug token createdAt match")
    assert not failures, ("clockStart, Rust (at, createdAt), C (at, createdAt)", failures)


if __name__ == "__main__":
    main()
