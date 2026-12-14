"""Compare the public config and startup options with fireemu 0.79.3."""

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli_config.tsv"


def documents():
    bounds = {"ttlSweepIntervalSeconds": (1, 259200), "maxVersionsPerPath": (1, 1000000),
              "maxBytes": (1048576, 1073741824)}
    with TABLE.open() as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            field = row["Field"]
            lo, hi = bounds[field]
            value = dict(low=lo-1, min=lo, max=hi, high=hi+1, fractional=1.5)[row["Bound"]]
            obj = {field: value}
            yield {"profile": row["Profile"], "firestore": obj if field.startswith("ttl") else {"history": obj}}
    for key, mode in (("cacheControl", "production"), ("clientCountry", "ignored")):
        for profile in ("strict", "emulator"):
            for value in (mode, False):
                yield {"profile": profile, "hosting": {key: value}}
    for host in ("localhost", "::1", "[::1]", "0.0.0.0", 1):
        yield {"bind": host}
    for fs in ({"apiMode": "invalid"}, {"apiMode": "mongodb-compatible"},
               {"edition": "enterprise", "apiMode": "mongodb-compatible"},
               {"textIndexDefinitionFile": "text.json"}, {"textIndexDefinitionFile": 1}, {"history": {"x": 1}}):
        yield {"firestore": fs}
    yield {"limits": {"catalog": "firestore-standard-2026-01-01", "queryCatalog": None,
                      "rulesCatalog": "firebase-rules-2026-01-01", "enforcement": "observe", "quotaAccounting": "off"}}
    yield {"limits": {"catalog": "firestore-standard-2025-01-01"}, "firestore": {"edition": "enterprise"}}
    yield {"limits": {"queryCatalog": None}, "firestore": {"edition": "standard"}}
    yield {"limits": {"queryCatalog": "firestore-standard-query-2026-01-01"}, "firestore": {"edition": "enterprise"}}
    for points in (-1, 0, 1, 10000, 10001):
        yield {"limits": {"warningThresholds": [{"basisPoints": points, "severity": "notice"}]}}
    for limits in ({"quotaAccounting": "observe"}, {"warningsAsErrors": ["bad"]},
                   {"firestorePlan": {"billingEnabled": True}}, {"perLimitWarningThresholds": {"bad": []}}):
        yield {"limits": limits}


def main():
    native, rust = (Path(arg).resolve() for arg in sys.argv[1:])
    failures = []
    with tempfile.TemporaryDirectory() as root:
        def compare(*args):
            def run(binary):
                p = subprocess.run([binary, *args], cwd=root, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
                data = json.loads(p.stdout) if p.stdout and "--json" in args else p.stdout
                if isinstance(data, list):
                    data = {v["key"]: v for v in data if v["key"].split(".")[0] in doc}
                return p.returncode, data, p.stderr
            expected, actual = run(rust), run(native)
            if expected != actual:
                failures.append((args, doc, expected, actual))

        for doc in documents():
            Path(root, "c.json").write_text(json.dumps(dict(schemaVersion=1, **doc)))
            compare("config", "show", "--config", "c.json", "--json")
            compare("up", "--plan", "--json", "--config", "c.json")
        doc = {"firestore": {"textIndexDefinitionFile": "text.json"}}
        path = Path(root, "c.json")
        path.write_text(json.dumps(dict(schemaVersion=1, **doc)))
        compare("up", "--only", "auth", "--plan", "--json", "--config", "c.json")
        compare("up", "--only", "firestore", "--owner-stdin", "--log-verbosity", "quiet", "--config", "c.json")
        doc["firestore"]["edition"] = "enterprise"
        path.write_text(json.dumps(dict(schemaVersion=1, **doc)))
        for contents in ({}, {"schemaVersion": 1}, {"schemaVersion": 1, "indexes": [{}]}):
            Path(root, "text.json").write_text(json.dumps(contents))
            compare("up", "--only", "firestore", "--owner-stdin", "--log-verbosity", "quiet", "--config", "c.json")
            compare("up", "--plan", "--json", "--config", "c.json")
        doc = {"bind": "localhost", "limits": {"enforcement": "observe"}, "hosting": {"cacheControl": "production"}}
        Path(root, "c.json").write_text(json.dumps(dict(schemaVersion=1, **doc)))
        compare("up", "--plan", "--json", "--config", "c.json")
        compare("up", "--plan", "--config", "c.json")
        doc = {}
        for cmd in ("up", "exec"):
            tail = ["--", "true"] if cmd == "exec" else []
            for flags in (["--seed-ready-file", "a"], ["--seed", "true", "--ready-file", "a", "--seed-ready-file", "./a"],
                          ["--inspect-functions", "1023"], ["--write-missing-indexes="],
                          ["--inspect-functions", "true", "--seed", "false", "--write-missing-indexes=x"],
                          ["--deny-inherited-emulator-env", "--inspect-functions", "65535"]):
                compare(cmd, "--plan", "--json", "--only", "auth", *flags, *tail)
        for flag in ("--seed", "--seed-ready-file", "--inspect-functions=9229", "--attach", "--plan", "--deny-inherited-emulator-env"):
            compare("config", "show", flag)
        for cmd in ("up", "exec"):
            compare(cmd, "--seed")
            compare(cmd, "--seed-ready-file")
            compare(cmd, "--plan", "--inspect-functions=9229")
        compare("up", "--attach")
        compare("up", "--inspect-functions=true")
        compare("up", "--inspect-functions", 'xx"yy')
        compare("exec", "--attach", "-P")
        compare("up", "--json")
        compare("up", "--plan", "--ui")
        compare("exec", "--attach", "--plan")
        compare("exec", "--attach", "--help")
        compare("exec", "--attach")
        for args, doc, expected, actual in failures:
            print(args, doc, str(expected)[-180:], str(actual)[-180:])
        assert not failures, len(failures)


if __name__ == "__main__":
    main()
