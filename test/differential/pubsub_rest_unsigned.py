"""Compare unsigned JSON admission and its public Pub/Sub state effects."""

import argparse
import csv
import http.client
import json
from pathlib import Path
import random
import subprocess
import tempfile
import time
from contextlib import contextmanager


PROJECT = "demo-pubsub-unsigned"
ROOT = f"/v1/projects/{PROJECT}"
TOPIC = ROOT + "/topics/messages"
DEAD_LETTER_TOPIC = ROOT + "/topics/undelivered"
CLOCK_START = "2026-02-01T08:00:00Z"
TABLE = Path(__file__).resolve().parents[2] / "verification/pict/pubsub-rest-unsigned.tsv"
NUMBERS = {
    "Missing": None,
    "Zero": "0",
    "Negative": "-1",
    "SmallFraction": "0.0",
    "Boolean": "true",
    "String": '"1"',
    "Null": "null",
    "One": "1",
    "MaximumStrictModify": "600",
    "AboveStrictModify": "601",
    "MinimumAttempts": "5",
    "NormalAttempts": "8",
    "MaximumAttempts": "100",
    "AboveAttempts": "101",
    "MaximumU32": "4294967295",
    "AboveU32": "4294967296",
    "MaximumI64": "9223372036854775807",
    "FirstU64": "9223372036854775808",
    "MaximumU64": "18446744073709551615",
    "AboveU64": "18446744073709551616",
    "LargeFraction": "9223372036854775808.0",
    "LargeExponent": "9.223372036854775808e18",
}
TOKEN = "number-spelling-placeholder"


@contextmanager
def server(binary, profile, reference):
    with tempfile.TemporaryDirectory(prefix="femu-pubsub-unsigned-") as directory:
        config, ready = Path(directory, "config.json"), Path(directory, "ready.json")
        config.write_text(json.dumps({"schemaVersion": 1, "profile": profile,
                                      "daemon": {"clockStart": CLOCK_START}}))
        args = [binary, "up", "--only", "pubsub", "--project", PROJECT, "--http-port", "0",
                "--pubsub-port", "0", "--config", config, "--ready-file", ready, "--owner-stdin"]
        if reference:
            args += ["--ui-port", "0", "--hub-port", "0", "--logging-port", "0"]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as child:
            try:
                deadline = time.monotonic() + 10
                while not ready.exists():
                    assert child.poll() is None and time.monotonic() < deadline, binary
                    time.sleep(.02)
                yield json.loads(ready.read_text())["environment"]["PUBSUB_EMULATOR_HOST"]
            finally:
                child.stdin.close()
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def request(host, method, path, body=None, number=None):
    raw = json.dumps(body) if body is not None else None
    if number is not None:
        assert raw.count(f'"{TOKEN}"') == 1
        raw = raw.replace(f'"{TOKEN}"', number)
    conn = http.client.HTTPConnection(host, timeout=5)
    try:
        conn.request(method, path, raw, {"Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status, json.loads(response.read())
    finally:
        conn.close()


def payloads(response):
    status, body = response
    if status != 200:
        return response
    out = []
    for entry in body.get("receivedMessages", []):
        assert entry["ackId"] and entry["message"]["messageId"] and entry["message"]["publishTime"]
        out.append(entry["message"]["data"])
    return status, tuple(out)


def with_number(body, field, number):
    if number is not None:
        body[field] = TOKEN
    return body


def dead_letter_policy(number):
    return with_number({"deadLetterTopic": DEAD_LETTER_TOPIC[4:]}, "maxDeliveryAttempts", number)


def create(host, sub, options, number=None):
    return request(host, "PUT", sub, {"topic": TOPIC[4:], **options}, number)


def pull(host, sub, number="10"):
    body = with_number({"returnImmediately": True}, "maxMessages", number)
    return request(host, "POST", sub + ":pull", body, number)


def publish(host):
    messages = [{"data": "YQ=="}, {"data": "Yg=="}]
    result = request(host, "POST", TOPIC + ":publish", {"messages": messages})
    assert result[0] == 200 and len(result[1]["messageIds"]) == 2, result


def exercise(host, sub, operation, number):
    dead_letter = operation.endswith("DeadLetter")
    field = "deadLetterPolicy" if dead_letter else "ackDeadlineSeconds"
    options = {field: dead_letter_policy(number)} if dead_letter else with_number({}, field, number)
    if operation.startswith("Create"):
        return create(host, sub, options, number), request(host, "GET", sub)
    initial_options = {"ackDeadlineSeconds": 30}
    if dead_letter:
        initial_options[field] = {"deadLetterTopic": DEAD_LETTER_TOPIC[4:], "maxDeliveryAttempts": 6}
    initial = create(host, sub, initial_options)
    assert initial[0] == 200 and initial[1]["ackDeadlineSeconds"] == 30, initial
    if dead_letter:
        assert initial[1][field] == initial_options[field], initial
    if operation.startswith("Patch"):
        response = request(host, "PATCH", sub, {"subscription": options, "updateMask": field}, number)
        return response, request(host, "GET", sub)
    publish(host)
    if operation == "Pull":
        return payloads(pull(host, sub, number)), payloads(pull(host, sub))
    initial_pull = pull(host, sub)
    assert payloads(initial_pull) == (200, ("YQ==", "Yg==")), initial_pull
    ack_ids = [entry["ackId"] for entry in initial_pull[1]["receivedMessages"]]
    body = with_number({"ackIds": ack_ids}, "ackDeadlineSeconds", number)
    response = request(host, "POST", sub + ":modifyAckDeadline", body, number)
    delivered = pull(host, sub)
    renewed = delivered[1].get("receivedMessages", [])
    assert all(entry["ackId"] not in ack_ids for entry in renewed), delivered
    used_ack_ids = [entry["ackId"] for entry in renewed] if renewed else ack_ids
    ack = request(host, "POST", sub + ":acknowledge", {"ackIds": used_ack_ids})
    return response, payloads(delivered), ack, payloads(pull(host, sub))


def observe(binary, profile, reference, cases):
    with server(binary, profile, reference) as host:
        for name in (TOPIC, DEAD_LETTER_TOPIC):
            topic = request(host, "PUT", name, {})
            assert topic[0] == 200, topic
        return [exercise(host, ROOT + f"/subscriptions/case-{i:03}", operation, number)
                for i, (operation, number) in enumerate(cases)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    with TABLE.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    rng = random.Random(8731)
    differences = 0
    for profile in ("emulator", "strict"):
        cases = [(row["Operation"], NUMBERS[row["Number"]]) for row in rows if row["Profile"].lower() == profile]
        for operation in ("Pull", "Create", "Patch", "Modify", "CreateDeadLetter", "PatchDeadLetter"):
            value = str(rng.randrange(2**63, 2**64))
            cases.extend(((operation, value), (operation, value + ".0")))
        expected = observe(args.reference.resolve(), profile, True, cases)
        actual = observe(args.native.resolve(), profile, False, cases)
        failed = [(case, rust, native) for case, rust, native in zip(cases, expected, actual)
                  if rust != native]
        print(f"{profile}: {len(cases)} cases, {len(failed)} differences")
        for case, rust, native in failed:
            print(f"{case}: Rust {rust!r}, native {native!r}")
        differences += len(failed)
    return int(differences != 0)


if __name__ == "__main__":
    raise SystemExit(main())
