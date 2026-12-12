"""Compare configuration number kinds, bounds and diagnostics with the Rust CLI."""
import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import time


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli-config-number.tsv"
U64_MAX = 2**64 - 1
FIELDS = {
    "httpPort": ("daemon", 0, 65535),
    "deletedDatabaseIdCooldownSeconds": ("firestore", 0, 300),
    "maxObjectBytes": ("storage", 1, 2143289343),
    "taskDispatchDeadlineSeconds": ("functions", 15, 1800),
    "maxGlobalConcurrency": ("functions", 1, U64_MAX),
    "pushMinimumRedeliveryIntervalMillis": ("pubsub", 0, 600000),
    "tokenTtlSeconds": ("appCheck", 1800, 604800),
    "maxStoredBytes": ("storage", 1, U64_MAX),
    "spillObjectBytes": ("storage", 1, U64_MAX),
}


def document(section, field, token, fmt="json", profile="default"):
    # Preserve the original token. A Python number would lose the sign in JSON -0.
    options = {"default": {}, "emulator": {"profile": "emulator"}, "exact": {"productionExact": True}}[profile]
    settings = dict(schemaVersion=1, **options)
    if fmt == "toml":
        text = "".join(f"{k} = {json.dumps(v)}\n" for k, v in settings.items()) + f"[{section}]\n{field} = {token}\n"
    else:
        text = json.dumps(settings)[:-1] + f',"{section}":{{"{field}":{token}}}}}'
    return fmt, text, f"{section}.{field}"


def storage_cases():
    table = TABLE.with_name("cli-config-number-storage.tsv")
    with table.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            size, other = row["Size"], row["Other"]
            number = {"zero": 0, "negative": -1, "string": "12"}[row["Value"]]
            invalid = False if other == "rules" else "invalid"
            settings = {size: number, other: invalid}
            if row["Layout"] == "toml":
                text = "schemaVersion = 1\n[storage]\n" + "".join(
                    f"{key} = {json.dumps(value)}\n" for key, value in settings.items())
                yield "toml", text, f"storage.{size}"
            else:
                if row["Layout"] == "sizeLast":
                    settings = {other: invalid, size: number}
                yield "json", json.dumps(dict(schemaVersion=1, storage=settings)), f"storage.{size}"

    sizes = ("maxObjectBytes", "bufferedBodyBudgetBytes", "maxStoredBytes", "spillObjectBytes")
    for index, size in enumerate(sizes):
        settings = {key: 0 for key in reversed(sizes[index:])}
        yield "json", json.dumps(dict(schemaVersion=1, storage=settings)), f"storage.{size}"


def cases():
    yield from storage_cases()
    with TABLE.open(newline="") as source:
        for row in csv.DictReader(source, delimiter="\t"):
            field = row["Field"]
            section, low, high = FIELDS[field]
            token = {
                "minimum": str(low), "maximum": str(high), "below": str(low - 1), "above": str(high + 1),
                "zero": "0", "negativeZero": "-0", "negativeZeroFloat": "-0.0", "wholeFloat": "1800.0",
                "fraction": "1.5", "exponent": "1.8e3", "string": '"15"', "unsigned": str(2**63),
            }[row["Value"]]
            yield document(section, field, token, row["Format"], row["Profile"])

    for settings in ({}, {"profile": "emulator"}, {"productionExact": True}):
        yield "json", json.dumps(dict(schemaVersion=1, **settings)), "functions.taskDispatchDeadlineSeconds"
    for port in ("database", "firestore", "functions", "http", "pubsub", "storage", "tasks"):
        yield document("daemon", port + "Port", "-0")
    for token in ("-0e+5", "0.0", "-8080.0", "8080.0", "8080.25", "1e16", "1e308", "-1e308", "-1e-400",
                  "-9223372036854775808", "18446744073709551616", "null", "true", "[]", "{}"):
        yield document("daemon", "httpPort", token)
    for token in ("-1", "1", "2", "null", "true", "[]", "{}"):
        yield document("functions", "maxGlobalConcurrency", token)
    for token in ("+0", "1_800", "-0"):
        yield document("daemon", "httpPort", token, "toml")
    for members in (
        '"daemon":{"httpPort":-0,"httpPort":0}',
        '"daemon":{"httpPort":0,"httpPort":-0}',
        '"daemon":{"pubsubPort":-1,"databasePort":65536}',
        '"daemon":{"storagePort":-0,"httpPort":-0}',
        '"daemon":{"httpPort":-0},"appCheck":{"tokenTtlSeconds":-0}',
        '"daemon":{"httpPort":-0},"storage":{"maxObjectBytes":-0}',
        '"functions":{"maxGlobalConcurrency":-0},"pubsub":{"pushMinimumRedeliveryIntervalMillis":-0}',
        '"functions":{"maxGlobalConcurrency":-0},"daemon":{"httpPort":-0}',
    ):
        yield "json", '{"schemaVersion":1,' + members + '}', "daemon.httpPort"

    rng = random.Random(793)
    for _ in range(24):
        field = rng.choice(list(FIELDS))
        section, low, high = FIELDS[field]
        value = rng.randint(low, min(high, 100000))
        yield document(section, field, f"{value}" + rng.choice(["", ".0", ".125", "e+2"]))


def outcome(binary, args, key):
    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    if result.returncode == 0 and args[0] == "config":
        rows = [row for row in json.loads(result.stdout) if row["key"] == key]
        return 0, rows, result.stderr
    return result.returncode, result.stdout, result.stderr


def check_notes(native, reference, directory):
    table = TABLE.with_name("cli-config-number-notes.tsv")
    with table.open(newline="") as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    rows.extend({"Format": fmt, "Note": "none", "Result": "storage"} for fmt in ("json", "toml"))
    for row in rows:
        settings = {"daemon": {"httpPort": 65536 if row["Result"] == "port" else 0}}
        if row["Note"] in ("firestore", "both"):
            settings["firestore"] = {"rules": "unused"}
        if row["Note"] in ("functions", "both"):
            settings["functions"] = {"isolation": "codebase"}
        if row["Result"] == "concurrency":
            settings.setdefault("functions", {})["maxGlobalConcurrency"] = 0
        if row["Result"] == "appcheck":
            settings["appCheck"] = {"tokenTtlSeconds": 0}
        if row["Result"] == "storage":
            settings["storage"] = dict(maxObjectBytes=1024, bufferedBodyBudgetBytes=8192, maxStoredBytes=4096,
                                       spillObjectBytes=2048, defaultBucket="both", buckets=["demo-storage"])
        path = directory / ("fireemu." + row["Format"])
        if row["Format"] == "json":
            path.write_text(json.dumps(dict(schemaVersion=1, **settings)))
        else:
            path.write_text("schemaVersion = 1\n" + "".join(
                f"{name}.{key} = {json.dumps(value)}\n"
                for name, options in settings.items() for key, value in options.items()))
        ready = directory / "ready.json"
        service = "storage" if row["Result"] == "storage" else "auth"
        for binary in (reference, native):
            ready.unlink(missing_ok=True)
            args = ["up", "--config", path, "--owner-stdin", "--only", service, "--ready-file", ready,
                    "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
            if binary == reference:
                args += ["--hub-port", "0", "--ui-port", "0", "--logging-port", "0", "--eventarc-port", "0"]
            if row["Result"] not in ("accepted", "storage"):
                if binary == reference:
                    expected = outcome(reference, ["config", "show", "--json", "--config", path], None)
                    assert expected[:2] == (1, b"") and expected[2].startswith(f"error: {path}: ".encode()), row
                result = outcome(binary, args, None)
                assert result == expected and not ready.exists(), (row, binary, expected, result)
                continue

            with subprocess.Popen([binary, *args], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.PIPE, text=True) as process:
                try:
                    deadline = time.monotonic() + 10
                    while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.02)
                    started = ready.exists()
                    _, stderr = process.communicate(timeout=5)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=5)
            assert started and process.returncode == 0, (row, binary, stderr)
            prefix = f"note: {path}: "
            notes = [line[len(prefix):] for line in stderr.splitlines() if line.startswith(prefix)]
            if binary == reference:
                expected_notes = notes
                assert len(notes) == int("firestore" in settings), (row, notes)
            else:
                # The native CLI also names supported reference settings that it ignores.
                if "functions" in settings:
                    expected_notes = expected_notes + ["functions.isolation is not implemented by femu_cli and is ignored"]
                assert notes == expected_notes, (row, notes, expected_notes)
    return len(rows)


def main(native, reference):
    compared = 0
    failures = []
    with tempfile.TemporaryDirectory(prefix="cli-config-number-") as root:
        note_count = check_notes(native, reference, Path(root))
        ready = Path(root) / "ready.json"
        for fmt, text, key in cases():
            path = Path(root) / ("fireemu." + fmt)
            path.write_text(text)
            show = ["config", "show", "--config", path, "--json"]
            expected = outcome(reference, show, key)
            actual = outcome(native, show, key)
            compared += 1
            if expected[0] == 0:
                assert len(expected[1]) == 1 and type(expected[1][0]["value"]) is int, (text, expected)
                if actual != expected or type(actual[1][0]["value"]) is not int:
                    failures.append((text, expected, actual))
            else:
                assert expected[:2] == (1, b"") and expected[2].startswith(f"error: {path}: ".encode()), (text, expected)
                if key.startswith("storage.") and key.split(".")[1] in FIELDS:
                    assert expected[2].startswith(f"error: {path}: {key} ".encode()), (text, key, expected)
                if actual != expected:
                    failures.append((text, expected, actual))
                    continue
                start = ["up", "--config", path, "--owner-stdin", "--only", "auth", "--ready-file", ready,
                         "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
                for binary in (reference, native):
                    result = outcome(binary, start, key)
                    assert result == expected and not ready.exists(), (binary, text, expected, result)
                compared += 1
    assert not failures, (len(failures), failures[:2])
    print(f"{compared} configuration number rows and diagnostics matched, plus {note_count} startup note cases")


if __name__ == "__main__":
    main(*sys.argv[1:])
