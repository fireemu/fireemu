"""Compare Firestore gRPC App Check records through each project's public session API."""
import argparse
import csv
import hashlib
import pathlib
import struct
import subprocess

from appcheck_observation_time import APP, OBSERVATIONS, PROJECT, SECRET, daemon

SECONDARY = "demo-grpc-secondary"
SECONDARY_APP = "1:456:web:abc"
STAMP = "2026-02-01T08:00:00Z"
NO_OBSERVATION = {"Unknown", "OtherService", "EmptyWrite", "EmptyListen"}


def field(number, data):
    if isinstance(data, str):
        data = data.encode()
    assert len(data) < 128 and number < 16
    return bytes((number * 8 + 2, len(data))) + data


def call(host, route, project, credential, token):
    service = "google.firestore.v1.Firestore"
    db = f"projects/{project}/databases/(default)"
    doc = f"{db}/documents/items/one"
    messages = [field(1, db)]
    method = route
    if route == "UpdateDocument":
        messages = [field(1, field(1, doc))]
    elif route == "GetDocument":
        messages = [field(1, doc)]
    elif route == "Write":
        messages.append(b"")
    elif route == "Listen":
        target = field(3, field(2, doc)) + bytes((5 * 8, 1))
        messages = [field(1, db) + field(2, target), bytes((3 * 8, 1))]
    elif route.startswith("Empty"):
        method = route.removeprefix("Empty")
        messages = []
    elif route == "OtherService":
        service = "fixture.v1.Unrelated"
        method = "Commit"

    body = b"".join(struct.pack(">BI", 0, len(msg)) + msg for msg in messages)
    headers = {"content-type": "application/grpc", "te": "trailers"}
    if credential == "Minted":
        headers["x-firebase-appcheck"] = token
    elif credential == "Invalid":
        headers["x-firebase-appcheck"] = "invalid-fixture-token"
    elif credential == "Owner":
        headers["authorization"] = "Bearer owner"
    args = ["curl", "--http2-prior-knowledge", "--silent", "--show-error", "--max-time", "10",
            "--dump-header", "-", "--output", "/dev/null", "--data-binary", "@-"]
    for name, value in headers.items():
        args.extend(["--header", name + ": " + value])
    result = subprocess.run([*args, f"http://{host}/{service}/{method}"], input=body, capture_output=True)
    assert result.returncode == 0, (route, result.stderr)
    def received(name):
        return [line.split(b":", 1)[1].strip() for line in result.stdout.splitlines()
                if line.lower().startswith(name + b":")]
    return received(b"grpc-status"), received(b"fireemu-code")


def exercise(binary, reference, rows, mode):
    digest = hashlib.sha256(SECRET.encode()).hexdigest()
    apps = [{"projectId": SECONDARY, "projectNumber": "456", "appId": SECONDARY_APP,
             "enabled": True, "debugTokenSha256": [digest]}]
    with daemon(binary, STAMP, reference, static_digests=[digest], extra_apps=apps, firestore_mode=mode) as (req, host):
        assert req("/v1/sessions", body={"name": "second", "project": SECONDARY}, control=True)[0] == 200
        tokens = {}
        for project, app in [(PROJECT, APP), (SECONDARY, SECONDARY_APP)]:
            status, exchange = req(f"/v1/projects/{project}/apps/{app}:exchangeDebugToken",
                                   body={"debugToken": SECRET})
            assert status == 200
            tokens[project] = exchange["token"]

        def rings():
            result = {}
            for name, project in [("default", PROJECT), ("second", SECONDARY)]:
                status, body = req(OBSERVATIONS.replace("/default/", f"/{name}/"), control=True)
                assert status == 200 and body["project"] == project, (status, project)
                result[project] = body
            return result

        previous = rings()
        answers = []
        for route, target, credential in rows:
            project = PROJECT if target == "Default" else SECONDARY
            statuses, codes = call(host, route, project, credential, tokens[project])
            current = rings()
            context = (mode, route, target, credential)
            denied = route not in NO_OBSERVATION and mode == "enforced" and credential in {"Missing", "Invalid"}
            appcheck_codes = [code for code in codes if code.startswith(b"APP_CHECK_")]
            if denied:
                expected_code = b"APP_CHECK_REQUIRED" if credential == "Missing" else b"APP_CHECK_INVALID"
                assert codes == [expected_code], (context, statuses, codes)
            else:
                assert not appcheck_codes, (context, statuses, codes)
            delta = {}
            for owner in current:
                before, after = previous[owner]["observations"], current[owner]["observations"]
                assert after[:len(before)] == before, context
                delta[owner] = after[len(before):]
                if route in NO_OBSERVATION or owner != project:
                    assert not delta[owner] and previous[owner]["counters"] == current[owner]["counters"], (context, owner, delta[owner])
                    continue
                assert len(delta[owner]) == 1, (context, owner, delta[owner])
                record = delta[owner][0]
                assert (record["service"], record["transport"], record["operation"]) == ("firestore", "grpc", route), (context, record)
                assert record["admitted"] == (not denied), (context, record)
                if credential == "Minted":
                    assert record["appId"] == (APP if owner == PROJECT else SECONDARY_APP), (context, record)
                if not record["admitted"]:
                    assert statuses == [b"7"], (context, statuses)
                if route in {"Commit", "UpdateDocument"} and record["admitted"]:
                    assert statuses == [b"0"], (context, statuses)
            answers.append((context, delta, {p: v["counters"] for p, v in current.items()}))
            previous = current
        return answers


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("native", type=pathlib.Path)
    parser.add_argument("reference", type=pathlib.Path)
    args = parser.parse_args()
    table = pathlib.Path(__file__).resolve().parents[2] / "verification/pict/grpc-appcheck-context.tsv"
    with table.open(newline="") as stream:
        rows = list(csv.reader(stream, delimiter="\t"))[1:]
    for mode in ("unenforced", "enforced"):
        expected = exercise(args.reference.resolve(), True, rows, mode)
        actual = exercise(args.native.resolve(), False, rows, mode)
        assert len(actual) == len(expected)
        for a, e in zip(actual, expected):
            assert a == e, (a, e)
        print(f"{mode}: {len(rows)} gRPC observation cases match")


if __name__ == "__main__":
    main()
