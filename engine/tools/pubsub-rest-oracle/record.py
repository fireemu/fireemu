#!/usr/bin/env python3
"""Records the reference's answers to the Pub/Sub REST cases into test/data/pubsub/rest-oracle.json.

usage: python3 tools/pubsub-rest-oracle/record.py [<reference fireemu binary>]
       python3 tools/pubsub-rest-oracle/record.py --compare build/femu_cli
       python3 tools/pubsub-rest-oracle/record.py --strict-overrides build/femu_cli

The default binary is ~/work/firebase-emulator/target/debug/fireemu. Every set runs on a fresh server with a frozen
clock at 2026-01-02T03:04:05Z and the default seed, so the answers (message ids, ack ids, etags) are deterministic.
test_ps_7_rest_oracle (test/test_ps_7.inc) replays each set against femu_ps_rest_handle and compares the bytes.

The strict profile follows production's front end where the reference does not: a method or path without an RPC is a 404
page, and a JSON syntax error has production's words. rest-oracle-strict-overrides.json holds the answers to those cases;
--strict-overrides writes it from `femu_cli`'s own answers, so read its diff before keeping it.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
BINARY = sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/work/firebase-emulator/target/debug/fireemu")
CLOCK = "2026-01-02T03:04:05Z"
TOKEN = "s3cret-token"  # a fixture value, not a secret

SETS = [
    ("main-emulator", "cases-main.json", False, None),
    ("main-strict", "cases-main.json", True, None),
    ("auth-strict-token", "cases-auth.json", True, TOKEN),
    ("auth-emulator-token", "cases-auth.json", False, TOKEN),
    ("auth-strict", "cases-auth.json", True, None),
]


OVERRIDES = os.path.join(ROOT, "test", "data", "pubsub", "rest-oracle-strict-overrides.json")


def replay(femu_cli):
    """Runs the recorded sets against `femu_cli up` over HTTP: (set, recorded case, its answer) for each case."""
    work = tempfile.mkdtemp()
    recorded = json.load(open(os.path.join(ROOT, "test", "data", "pubsub", "rest-oracle.json")))
    for entry in recorded:
        config = {"schemaVersion": 1, "profile": "strict" if entry["strict"] else "emulator",
                  "daemon": {"clockStart": CLOCK}}
        if entry["token"] is not None:
            config["pubsub"] = {"authentication": {"localBearerToken": entry["token"]}}
        config_path = os.path.join(work, entry["set"] + ".config.json")
        json.dump(config, open(config_path, "w"))
        cases_path = os.path.join(work, entry["set"] + ".cases.json")
        json.dump([{"name": c["name"], "method": c["method"], "path": c["path"], "headers": c["headers"],
                    "body": c["body"]} for c in entry["cases"]], open(cases_path, "w"))
        result_path = os.path.join(work, entry["set"] + ".out.json")
        subprocess.run([sys.executable, os.path.join(HERE, "oracle.py"), "femu", femu_cli, config_path, cases_path,
                        result_path], check=True)
        for want, got in zip(entry["cases"], json.load(open(result_path))):
            yield entry, want, {"status": got["status"], "type": got["type"], "answer": got["body"]}


def compare(femu_cli):
    """Prints the cases whose answers differ from the recorded ones."""
    overrides = {(o["set"], o["name"]): o for o in json.load(open(OVERRIDES))}
    differ = 0
    for entry, want, got in replay(femu_cli):
        want = overrides.get((entry["set"], want["name"]), want)
        if any(want[key] != got[key] for key in got):
            differ += 1
            print(entry["set"], want["name"], want["status"], got["status"])
    print(differ, "cases differ")
    return 1 if differ else 0


def write_overrides(femu_cli):
    rows = [{"set": entry["set"], "name": want["name"], **got} for entry, want, got in replay(femu_cli)
            if entry["strict"] and any(want[key] != got[key] for key in got)]
    with open(OVERRIDES, "w") as f:
        json.dump(rows, f, indent=1, ensure_ascii=True)
        f.write("\n")
    print(OVERRIDES, len(rows), "cases")


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--compare":
        sys.exit(compare(os.path.abspath(sys.argv[2])))
    if len(sys.argv) > 2 and sys.argv[1] == "--strict-overrides":
        return write_overrides(os.path.abspath(sys.argv[2]))
    work = tempfile.mkdtemp()
    subprocess.run([sys.executable, os.path.join(HERE, "cases.py")], cwd=work, check=True)
    out = []
    for name, cases, strict, token in SETS:
        config = {"schemaVersion": 1, "profile": "strict" if strict else "emulator", "daemon": {"clockStart": CLOCK}}
        if token is not None:
            config["pubsub"] = {"authentication": {"localBearerToken": token}}
        config_path = os.path.join(work, name + ".config.json")
        json.dump(config, open(config_path, "w"))
        result_path = os.path.join(work, name + ".out.json")
        subprocess.run([sys.executable, os.path.join(HERE, "oracle.py"), "ref", BINARY, config_path,
                        os.path.join(work, cases), result_path], check=True)
        sent = json.load(open(os.path.join(work, cases)))
        answers = json.load(open(result_path))
        records = []
        for case, answer in zip(sent, answers):
            records.append({"name": case["name"], "method": case["method"], "path": case["path"],
                            "headers": case["headers"], "body": answer["sent"], "status": answer["status"],
                            "type": answer["type"], "answer": answer["body"]})
        out.append({"set": name, "strict": strict, "token": token, "cases": records})
    target = os.path.join(ROOT, "test", "data", "pubsub", "rest-oracle.json")
    with open(target, "w") as f:
        json.dump(out, f, indent=1, ensure_ascii=True)
        f.write("\n")
    print(target, sum(len(s["cases"]) for s in out), "cases")


if __name__ == "__main__":
    main()
