#!/usr/bin/env python3
"""Records the reference's answers to the Pub/Sub REST cases into test/data/pubsub/rest-oracle.json.

usage: python3 tools/pubsub-rest-oracle/record.py [<reference fireemu binary>]

The default binary is ~/work/firebase-emulator/target/debug/fireemu. Every set runs on a fresh server with a frozen
clock at 2026-01-02T03:04:05Z and the default seed, so the answers (message ids, ack ids, etags) are deterministic.
test_ps_7_rest_oracle (test/test_ps_7.inc) replays each set against femu_ps_rest_handle and compares the bytes.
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


def main():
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
