"""Compare inspection commands, including diagnostics and exact JSON formatting."""

import csv
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile


def main(native, rust):
    tools = [Path(binary).resolve() for binary in (rust, native)]
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli_config_cap.tsv"
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)

        def check(*args):
            results = []
            for tool in tools:
                out = root / "out"
                if "--out" in args and args[-1] == "out":
                    out.write_bytes(b"old")
                    out.chmod(0o640)
                proc = subprocess.run([tool, *args], cwd=root, capture_output=True)
                stdout = re.sub(rb'(?m)^(  "version": )"[^"]+"', rb'\1"<version>"', proc.stdout)
                results.append((proc.returncode, stdout, proc.stderr, out.read_bytes() if out.exists() else None))
                if out.exists():
                    assert out.stat().st_mode & 0o777 == 0o640
            for expected, actual in zip(*results):
                if expected != actual:
                    if isinstance(actual, bytes):
                        i = next((i for i, pair in enumerate(zip(expected, actual)) if pair[0] != pair[1]), min(len(expected), len(actual)))
                        raise AssertionError((args, i, expected[i:i+180], actual[i:i+180]))
                    raise AssertionError((args, results[0][::2], results[1][::2]))
            return results[0]

        schema = check("config", "schema")[1]
        for tool in tools:
            created = root / "nested" / "schema.json"
            created.parent.mkdir(exist_ok=True)
            result = subprocess.run([tool, "config", "schema", "--out", "nested/schema.json"], cwd=root, capture_output=True)
            assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")
            assert created.read_bytes() == schema and list(created.parent.iterdir()) == [created]
            created.unlink()
        assert check("config", "schema", "--out", "out")[3] == schema
        (root / "link").symlink_to("out")
        assert check("config", "schema", "--out", "link")[0] == 1
        assert (root / "link").is_symlink() and (root / "out").read_bytes() == schema
        check("config", "lint")
        check("capabilities")
        for args in [("config", "lint"), ("config", "lint", "--json"), ("capabilities",)]:
            for tool in tools:
                reader, writer = os.pipe()
                os.close(reader)
                with os.fdopen(writer, "wb") as pipe:
                    proc = subprocess.run([tool, *args], cwd=root, stdout=pipe, stderr=subprocess.PIPE)
                    assert (proc.returncode, proc.stderr) == (0, b"")
            with open(os.devnull, "rb") as unwritable:
                proc = subprocess.run([tools[1], *args], cwd=root, stdout=unwritable, stderr=subprocess.PIPE)
                assert proc.returncode != 0 and proc.stderr
        cfg = root / "fireemu.json"
        cfg.write_text(json.dumps({"schemaVersion": 1, "bind": "localhost", "firestore": {"rules": "x"}}))
        (root / "allow").write_bytes(b"\xef\xbb\xbf# allow\r\n\r\n bind # local\r\nfirestore.*\r\n")
        allowed = {"none": [], "exact": ["--allow", "bind"], "prefix": ["--allow", "firestore.*"], "file": ["--allow-file", "allow"]}
        with table.open() as rows:
            for row in csv.DictReader(rows, delimiter="\t"):
                flags = ["--json"] if row["Format"] == "json" else []
                if row["Deny"] == "on":
                    flags.append("--deny-ineffective")
                check("config", "lint", "--config", cfg.name, *flags, *allowed[row["Allow"]])
        check("config", "lint", "--allow", "bind", "--allow", "firestore.rules", "--deny-ineffective")
        check("config", "lint", "--allow", "bogus.*")
        (root / "allow").write_bytes(b"\xff")
        check("config", "lint", "--allow-file", "allow")
        (root / "allow").write_bytes(b"unknown\n\xff")
        check("config", "lint", "--allow-file", "allow")
        check("capabilities", "--json")
        check("capabilities", "--only", "auth")
        check("capabilities", "--no-config-discovery")
        check("capabilities", "--config", cfg.name)
        with table.with_name("cli_eventarc.tsv").open() as rows:
            for row in csv.DictReader(rows, delimiter="\t"):
                profile = {"productionExact": True} if row["Profile"] == "exact" else {"profile": row["Profile"]}
                eventarc = {}
                if row["Authentication"] != "absent":
                    eventarc["authentication"] = row["Authentication"]
                if row["Credentials"] == "empty":
                    eventarc["oauthCredentials"] = {}
                cfg.write_text(json.dumps(dict(profile, schemaVersion=1, eventarc=eventarc)))
                check("capabilities", "--config", cfg.name)
        for scopes in [["a"], ["a", "a"], [""]]:
            credentials = {"a" * 64: {"scopes": scopes}}
            cfg.write_text(json.dumps({"schemaVersion": 1, "eventarc": {"oauthCredentials": credentials}}))
            check("capabilities", "--config", cfg.name)
        for profile in [{"profile": "emulator"}, {"profile": "strict"}, {"productionExact": True}]:
            cfg.write_text(json.dumps(dict(profile, schemaVersion=1)))
            check("capabilities", "--config", cfg.name, "-P", "demo-test")
            check("config", "lint", "--only", "auth")
        for invalid in [{"schemaVersion": 2}, {"schemaVersion": 1, "bad": True}, {"schemaVersion": 1, "profile": "bad"}]:
            cfg.write_text(json.dumps(invalid))
            check("config", "lint", "--config", cfg.name)
        complete = {
            "schemaVersion": 1, "bind": "localhost",
            "limits": {"catalog": "firestore-standard-2026-01-01", "queryCatalog": None,
                       "rulesCatalog": "firebase-rules-2026-01-01", "enforcement": "observe"},
            "firestore": {
                "rules": "x", "explain": False, "pipeline": {"enabled": False, "executionMode": "strict-native"},
                "textSearch": {
                    "fidelity": "strict-validation-only", "analyzer": "x", "scorePrecision": "approximate",
                    "multipleIndexPolicy": "warn-and-deterministic", "indexBuildPolicy": "synchronous",
                    "visibilityPolicy": "atomic-with-commit", "visibilityLag": None,
                    "queryLanguagePolicy": "index-default-or-autodetect",
                    "backendDefaultLanguageOverride": "implicit-language-field", "snapshotPolicy": "materialized",
                    "warnings": {"broadCandidateCount": 1, "scoreCandidateCount": 1, "warningsAsErrors": []},
                },
            },
            "rules": {"staticLimitChecks": False, "runtimeBudgets": False, "compiledSize": {"mode": "estimate", "oracle": "off"},
                      "diagnostics": {"format": "human", "largestContributors": 1}},
            "auth": {"enabled": False, "projectIssuer": "x", "secretMaterialization": "redact"},
            "storage": {"persistence": "memory"}, "trace": {"enabled": False, "canonical": False},
        }
        cfg.write_text(json.dumps(complete))
        report = check("config", "lint", "--json", "--allow", "firestore.textSearch.*", "--deny-ineffective")
        assert len(json.loads(report[1])["ineffective"]) == 34
        check("capabilities")
        keys = [row["key"] for row in json.loads(report[1])["ineffective"]]
        rng = random.Random(793)
        for _ in range(12):
            subset = {"schemaVersion": 1, "profile": rng.choice(["emulator", "strict"])}
            if subset["profile"] == "strict":
                subset["productionExact"] = rng.choice([True, False])
            for key in rng.sample(keys, rng.randrange(len(keys) + 1)):
                source, target = complete, subset
                *parts, leaf = key.split(".")
                for part in parts:
                    source = source[part]
                    target = target.setdefault(part, {})
                target[leaf] = source[leaf]
            cfg.write_text(json.dumps(subset))
            check("config", "lint", "--json", "--deny-ineffective", "--allow", rng.choice(keys), "--allow", "firestore.textSearch.*")
            check("capabilities")
        cfg.write_text('{"schemaVersion":')
        check("config", "lint", "--config", cfg.name)
        for invalid in [{"bind": False}, {"bind": "0.0.0.0"}, {"limits": {"catalog": "bad"}},
                        {"limits": {"enforcement": "strict"}}, {"trace": {"enabled": 1}},
                        {"firestore": {"textSearch": {"fidelity": "bad"}}},
                        {"firestore": {"textSearch": {"visibilityLag": {"maxLogicalDelayMillis": 0, "typo": True}}}},
                        {"firestore": {"textSearch": {"unknown": True}}},
                        {"firestore": {"textSearch": {"fidelity": "strict-validation-only", "scorePrecision": "exact"}}},
                        {"firestore": {"textSearch": {"visibilityPolicy": "virtual-lag"}}},
                        {"firestore": {"textSearch": {"fidelity": "upstream-proxy"}}},
                        {"firestore": {"pipeline": {"executionMode": "proxy"}}},
                        {"firestore": {"edition": "standard"}, "limits": {"queryCatalog": None}},
                        {"firestore": {"edition": "enterprise"}, "limits": {"catalog": "firestore-standard-2026-01-01"}},
                        {"firestore": {"edition": "enterprise"}, "limits": {"queryCatalog": "firestore-standard-query-2026-01-01"}}]:
            cfg.write_text(json.dumps(dict(invalid, schemaVersion=1)))
            check("config", "lint", "--config", cfg.name)
        (root / "test.toml").write_text('schemaVersion = 1\n[trace]\nenabled = false\n')
        check("config", "lint", "--config", "test.toml", "--json")
        (root / "allow").write_text("　trace.*　\n", encoding="utf-8")
        check("config", "lint", "--config", "test.toml", "--allow-file", "allow", "--deny-ineffective")
        check("config", "lint", "--allow", 'a"b')
        check("config", "lint", "--config", "missing.json")
        check("config", "lint", "--only", "invalid")
        check("capabilities", "--only", "invalid")
        check("config", "lint", "--allow-file", "missing")
        check("capabilities", "--config", "test.toml", "--project", "sample")
        fb = root / "fb.json"
        for database in [{"rules": 7}, {"rules": "a\nb"}, [{}], [{"rules": "x"}], [{"rules": "x", "instance": "demo"}]]:
            fb.write_text(json.dumps({"database": database}))
            check("config", "lint", "--firebase-json", fb.name)
            check("capabilities", "--firebase-json", fb.name)
        for section in ["rewrites", "headers"]:
            for re_pat in ["*", "a{no}", "{2}", "a{}", r"\({2}", r"\|{2}"]:
                fb.write_text(json.dumps({"hosting": {"public": "x", section: [{"regex": re_pat}]}}))
                check("config", "lint", "--firebase-json", fb.name, "--deny-skipped-services")
        fb.write_text('{"hosting":{"source":"."}}')
        for args in [[], ["--only", "auth"], ["--only", "hosting"], ["--json", "--deny-skipped-services"]]:
            check("config", "lint", "--firebase-json", fb.name, *args)
        check("capabilities", "--firebase-json", fb.name)
        for document in [{"hosting": []}, {"hosting": [{"public": "www"}]},
                         {"emulators": {"hosting": {"host": "0.0.0.0"}}},
                         {"emulators": {"hosting": {"port": 65536}}}]:
            fb.write_text(json.dumps(document))
            check("config", "lint", "--config", fb.name, "--deny-skipped-services", "--json")
        fb.write_text('{"hosting":{"public":"x","rewrites":[{"regex":"("}]}}')
        check("config", "lint", "--firebase-json", fb.name)
        check("config", "lint", "--firebase-json", fb.name, "--json")
        fb.write_text('{"storage":[{"target":"one","rules":"storage.rules"}]}')
        check("config", "lint", "--firebase-json", fb.name)
        fb.write_text('{"hosting":{"target":"web","public":"www"}}')
        check("config", "lint", "--firebase-json", fb.name)
        (root / ".firebaserc").write_text(json.dumps({
            "projects": {"stage": "demo-stage"},
            "targets": {"demo-stage": {"hosting": {"web": ["demo-site"]}}},
        }))
        check("capabilities", "--firebase-json", fb.name, "-P", "stage")
        check("capabilities", "--firebase-json", fb.name, "--project", "other")
    print("CLI configuration and capability checks passed")


if __name__ == "__main__":
    main(*sys.argv[1:])
