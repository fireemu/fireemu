import argparse
import csv
import json
import pathlib
import subprocess
import tempfile

DIGEST = "a" * 64
APP = {"projectId": "demo-metadata", "projectNumber": "123", "appId": "1:123:web:abc", "debugTokenSha256": [DIGEST]}
APP_KEYS = {
    "appCheck.enabled", "appCheck.debugTokens", "appCheck.storageServerRequests", "appCheck.tokenSigning",
    "appCheck.tokenTtlSeconds", "appCheck.apps", "appCheck.services.auth", "appCheck.services.firestore",
    "appCheck.services.storage",
}


def run(binary, config, only=None):
    command = [binary, "config", "show", "--config", config, "--json"]
    if only != "all":
        command.extend(["--only", only])
    completed = subprocess.run(command, capture_output=True, text=True, timeout=5)
    assert completed.returncode == 0, completed.stderr
    assert DIGEST not in completed.stdout and DIGEST not in completed.stderr
    rows = json.loads(completed.stdout)
    result = {row["key"]: row for row in rows}
    assert len(result) == len(rows), result.keys()
    return result


def known_profile_default(row, key, reference, native):
    if row["Profile"] != "default" or row["Block"] != "missing":
        return False
    if key == "appCheck.debugTokens":
        return reference["value"] == "any" and native == {**reference, "value": "registered"}
    if key == "appCheck.enabled":
        effective = reference["effective"]
        return (effective["exchange"] == 'on: any well-formed debug token (appCheck.debugTokens "any")'
                and effective["callables"] == "on: enforceAppCheck is honoured per function"
                and native == {**reference, "effective": {**effective, "exchange": "off", "callables": "off"}})
    return False


def validate_refusal(binary, config):
    completed = subprocess.run([binary, "config", "show", "--config", config, "--json"],
                               capture_output=True, text=True, timeout=5)
    assert completed.returncode != 0 and not completed.stdout and DIGEST not in completed.stderr, completed



def configuration(row):
    config = {"schemaVersion": 1}
    if row["Profile"] == "exact":
        config.update(profile="strict", productionExact=True)
    elif row["Profile"] != "default":
        config["profile"] = row["Profile"]
    if row["Block"] == "off":
        config["appCheck"] = {"enabled": False, "debugTokens": "any"}
    elif row["Block"] == "registered":
        config["appCheck"] = {
            "enabled": True, "tokenTtlSeconds": 1800, "apps": [APP, {**APP, "appId": "1:123:web:def", "enabled": False, "debugTokenSha256": []}],
            "services": {"auth": "enforced", "storage": "unenforced"}, "storageServerRequests": "capability",
        }
    elif row["Block"] == "open":
        config["appCheck"] = {"debugTokens": "any"}
    return config


parser = argparse.ArgumentParser(description="Compare public App Check configuration metadata.")
parser.add_argument("native", type=pathlib.Path)
parser.add_argument("reference", type=pathlib.Path)
args = parser.parse_args()
root = pathlib.Path(__file__).resolve().parents[2]
with (root / "verification/pict/config-show-appcheck.tsv").open(newline="") as table:
    rows = list(csv.DictReader(table, delimiter="\t"))

omissions = set()
matches = 0
known_differences = 0
with tempfile.TemporaryDirectory() as directory:
    config = pathlib.Path(directory) / "fireemu.json"
    for row in rows:
        config.write_text(json.dumps(configuration(row)))
        reference = run(args.reference.resolve(), config, row["Only"])
        native = run(args.native.resolve(), config, row["Only"])
        assert APP_KEYS <= reference.keys() and APP_KEYS <= native.keys(), row
        assert native.keys() <= reference.keys(), row
        omissions.update(reference.keys() - native.keys())
        for key in native:
            if native[key] == reference[key]:
                matches += 1
            elif known_profile_default(row, key, reference[key], native[key]):
                known_differences += 1
                print(f"known profile default difference {row}: {key}")
            else:
                raise AssertionError((row, key, reference[key], native[key]))
    config.write_text(json.dumps({"schemaVersion": 1, "appCheck": {"tokenTtlSeconds": 1799, "apps": [APP]}}))
    for binary in (args.reference, args.native):
        validate_refusal(binary.resolve(), config)
print(f"{len(rows)} cases, {matches} matching rows, {known_differences} known profile default differences")
print(f"{len(omissions)} omitted Rust keys: {', '.join(sorted(omissions))}")
