import argparse
import csv
import json
import pathlib
import subprocess
import tempfile

DIGEST = "a" * 64
FIXTURE_KEY = "synthetic-fixture-key-not-a-secret"
APP = {"projectId": "demo-metadata", "projectNumber": "123", "appId": "1:123:web:abc", "debugTokenSha256": [DIGEST]}
APP_KEYS = {
    "appCheck.enabled", "appCheck.debugTokens", "appCheck.storageServerRequests", "appCheck.tokenSigning",
    "appCheck.tokenTtlSeconds", "appCheck.apps", "appCheck.services.auth", "appCheck.services.firestore",
    "appCheck.services.storage",
}

PRIORITY_KEYS = {
    "$schema", "schemaVersion", "profile", "productionExact", "projects.requireDemoPrefix",
    "projects.unknownProjects", "daemon.clockStart", "daemon.clock",
    "daemon.httpPort", "daemon.firestorePort", "daemon.functionsPort", "daemon.databasePort",
    "daemon.pubsubPort", "daemon.tasksPort", "firestore.edition", "firestore.databaseCreateTime",
    "firestore.deletedDatabaseIdCooldownSeconds", "firestore.missingIndexes", "auth.idTokenSigning",
    "auth.improvedEmailPrivacy", "storage.undeclaredBuckets", "functions.clock.tasks", "functions.clock.date",
    "functions.maxGlobalConcurrency", "functions.taskNameReuse", "database.defaultAccess",
    "pubsub.pushMinimumRedeliveryIntervalMillis",
    "auth.apiKeys", "auth.allowUnsignedCustomTokens",
    "auth.allowUnsignedIdTokens", "pubsub.authentication.localBearerToken",
    "pubsub.deadLetterAuthorization",
    "storage.maxStoredBytes",
}

RUNTIME_GAPS = {
    "functions.taskRetryDefaults", "functions.taskRetryBackoff", "functions.isolation",
    "functions.authBlockingToken", "pubsub.restNegativeCache",
}


def run(binary, config, only=None):
    command = [binary, "config", "show", "--config", config, "--json"]
    if only != "all":
        command.extend(["--only", only])
    completed = subprocess.run(command, capture_output=True, text=True, timeout=5)
    assert completed.returncode == 0, completed.stderr
    assert all(secret not in completed.stdout + completed.stderr for secret in (DIGEST, FIXTURE_KEY))
    rows = json.loads(completed.stdout)
    result = {row["key"]: row for row in rows}
    assert len(result) == len(rows), result.keys()
    return result


def known_profile_default(row, key, reference, native):
    if row["Profile"] != "default":
        return False
    expected_values = {
        "profile": ("strict", "emulator"),
        "firestore.missingIndexes": ("refuse", "report"),
        "auth.improvedEmailPrivacy": (True, False),
        "storage.undeclaredBuckets": ("warn", "create"),
        "functions.taskNameReuse": ("immediate", "retained"),
    }
    if key in expected_values and reference["source"] != "explicit":
        rust, c = expected_values[key]
        return reference["value"] == rust and native == {**reference, "value": c}
    if row["Block"] != "missing":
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
    if row["Block"] == "registered":
        config.update(
            daemon={"httpPort": 0, "firestorePort": 8181, "functionsPort": 5002,
                    "tasksPort": 9501, "databasePort": 9002, "pubsubPort": 8087,
                    "clockStart": "2026-02-01T08:00:00+01:00", "callerTimes": "clockOrWall"},
            firestore={"edition": "enterprise", "databaseCreateTime": "2026-02-01T06:00:00Z",
                       "deletedDatabaseIdCooldownSeconds": 30, "missingIndexes": "report"},
            auth={"idTokenSigning": "unsigned-emulator", "improvedEmailPrivacy": False, "apiKeys": [FIXTURE_KEY]},
            projects={"requireDemoPrefix": False, "unknownProjects": "serve"},
            functions={"maxGlobalConcurrency": 4, "taskNameReuse": "retained", "clock": {"date": "virtual", "tasks": "virtual"}},
            storage={"undeclaredBuckets": "create"},
            database={"defaultAccess": "open"},
            pubsub={"restNegativeCache": "off", "pushMinimumRedeliveryIntervalMillis": 24,
                    "authentication": {"localBearerToken": FIXTURE_KEY}},
        )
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
        assert APP_KEYS | PRIORITY_KEYS <= reference.keys() and APP_KEYS | PRIORITY_KEYS <= native.keys(), row
        assert native.keys() <= reference.keys() and not RUNTIME_GAPS & native.keys(), row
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
    for exact in (False, True):
        functions = {
            "taskRetryDefaults": "emulated" if exact else "production",
            "taskRetryBackoff": "declared" if exact else "production",
            "isolation": "codebase" if exact else "function",
            "authBlockingToken": "emulated" if exact else "production",
        }
        pubsub = {"restNegativeCache": "off" if exact else "production"}
        config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "productionExact": exact,
                                      "functions": functions, "pubsub": pubsub}))
        reference = run(args.reference.resolve(), config, "all")
        native = run(args.native.resolve(), config, "all")
        for prefix, options in (("functions", functions), ("pubsub", pubsub)):
            for name, value in options.items():
                key = f"{prefix}.{name}"
                assert reference[key]["value"] == value and reference[key]["source"] == "explicit", (exact, reference[key])
        assert not RUNTIME_GAPS & native.keys(), (exact, RUNTIME_GAPS & native.keys())
    print("Runtime gaps: explicit Rust configuration verified and excluded from C metadata")
    toml = pathlib.Path(directory) / "fireemu.toml"
    toml.write_text(
        'schemaVersion = 1\nprofile = "strict"\n'
        '[daemon]\nclockStart = "2026-02-01T08:00:00Z"\n'
        '[appCheck]\nenabled = true\ntokenTtlSeconds = 1800\n'
        f'[auth]\napiKeys = ["{FIXTURE_KEY}"]\n'
    )
    reference = run(args.reference.resolve(), toml, "all")
    native = run(args.native.resolve(), toml, "all")
    assert native.keys() == APP_KEYS | PRIORITY_KEYS
    assert native == {key: reference[key] for key in native}
    print("TOML retained input: all displayed rows match")
    config.write_text(json.dumps({"schemaVersion": 1, "profile": "strict", "firebaseJson": "firebase.json"}))
    (config.parent / "firebase.json").write_text(json.dumps({"emulators": {"firestore": {"port": 8282}}}))
    reference = run(args.reference.resolve(), config, "all")
    native = run(args.native.resolve(), config, "all")
    port_rows = {key for key in PRIORITY_KEYS if key.startswith("daemon.") and key.endswith("Port")}
    assert native.keys() == (APP_KEYS | PRIORITY_KEYS) - port_rows
    assert reference["daemon.firestorePort"]["value"] == 8282
    assert native == {key: reference[key] for key in native}
    print("Firebase overlay: displayed rows match; six unresolved port rows stay omitted")

print(f"{len(rows)} cases, {matches} matching rows, {known_differences} known profile default differences")
print(f"{len(omissions)} omitted Rust keys: {', '.join(sorted(omissions))}")
