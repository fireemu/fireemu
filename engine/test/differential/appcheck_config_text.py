"""Check the complete App Check diagnostics, including escaped NUL and non-ASCII bytes."""
import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unicodedata


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/appcheck-config-text.tsv"


def diagnostic(text):
    short = {"\0": "\\0", "\n": "\\n", "\t": "\\t", "\r": "\\r"}
    # Account for format characters added after the Unicode data shipped with Python 3.9.
    return "".join(short.get(c, "\\u{%x}" % ord(c)) if unicodedata.category(c) in ("Cc", "Cf")
                   or 0x890 <= ord(c) <= 0x891 or 0x13439 <= ord(c) <= 0x1343F else c for c in text)


def app(index=0):
    return dict(projectId=f"p{index}", projectNumber=str(index + 1), appId=f"a{index}")


def unknown_keys():
    with TABLE.open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            section = row["Section"]
            index = 0 if section == "firstApp" else 12
            name = {"block": "appCheck", "services": "appCheck.services"}.get(section, f"appCheck.apps[{index}]")
            prefix = f"unknown config key {name}."
            left, right = {
                "plain": ("k", "z"), "utf8": ("炎", "🍊"), "embeddedNul": ("auth\0", "tail"),
                "leadingNul": ("\0", "tail"), "trailingNul": ("key", "\0"), "control": ('"\\\n', "\x1f"),
            }[row["Text"]]
            size = {"short": 0, "fit": 511, "boundary": 512, "over": 513, "long": 4096}[row["Message"]]
            key = left + "x" * max(0, size - len((prefix + left + right).encode())) + right
            if section == "block":
                block = {key: 1, "enabled": 0}
            elif section == "services":
                block = {"services": {key: "bad"}}
            else:
                block = {"apps": [app(i) for i in range(index)] + [{key: False, "enabled": 1}]}
            config = dict(schemaVersion=1, appCheck=block)
            if row["Profile"] != "default":
                config["profile"] = row["Profile"]
            yield json.dumps(config, ensure_ascii=row["Encoding"] == "escaped"), prefix + key

    spans = [(0, 31), (127, 159), (0xad, 0xad), (0x600, 0x605), (0x61c, 0x61c), (0x6dd, 0x6dd), (0x70f, 0x70f),
             (0x890, 0x891), (0x8e2, 0x8e2), (0x180e, 0x180e), (0x200b, 0x200f), (0x202a, 0x202e), (0x2060, 0x2064),
             (0x2066, 0x206f), (0xfeff, 0xfeff), (0xfff9, 0xfffb), (0x110bd, 0x110bd), (0x110cd, 0x110cd),
             (0x13430, 0x1343f), (0x1bca0, 0x1bca3), (0x1d173, 0x1d17a), (0xe0001, 0xe0001), (0xe0020, 0xe007f)]
    scalars = "".join(chr(i) for lo, hi in spans for i in range(max(lo - 1, 0), hi + 2))
    key = scalars + "\u0301\u2028\u2029\u00a0\"'\\"
    yield json.dumps(dict(schemaVersion=1, appCheck={"services": {key: "off"}})), "unknown config key appCheck.services." + key
    rng = random.Random(793)
    for key in ["", "enabled\0", "\0", "a\0long", "x" * 65535] + [
            "".join(rng.choices("x雪\0🙂\t\n", k=rng.randint(1, 800))) for _ in range(8)]:
        yield json.dumps(dict(schemaVersion=1, appCheck={key: 1})), "unknown config key appCheck." + key


def settings():
    signing = {"valid": "instance-rsa", "typo": "HS256", "wrongType": False, "control": 'x"\0\n\\\u200b\u0301',
               "unicode": "雪" * 200 + "🙂"}
    ttl = {"min": 1800, "max": 604800, "below": 1799, "above": 604801, "string": "3600",
           "float": 1800.0, "unsigned": 2**63}
    digest = "0123456789abcdef" * 4
    hashes = {"valid": [digest], "invalid": [digest, digest.upper()], "wrongType": digest,
              "wrongEntry": [digest, None], "excess": [digest] * 129}
    with TABLE.with_name("appcheck-config-text-values.tsv").open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            second = app(1)
            registration = row["Registration"]
            if registration == "missing":
                del second["projectId"]
            elif registration == "empty":
                second["appId"] = ""
            elif registration == "long":
                second["appId"] = "x\0" + "雪" * 300 + "🙂"
            elif registration == "project":
                second.update(projectId="雪" * 22, appId="x\0y\u202e")
            elif registration == "number":
                second["projectNumber"] = "01"
            elif registration == "mismatch":
                second["appId"] = "1:1:web:"
            elif registration == "duplicate":
                second = app()
            if row["Digest"] != "absent":
                second["debugTokenSha256"] = hashes[row["Digest"]]
            block = {"apps": [app(), second]}
            if row["Signing"] != "absent":
                block["tokenSigning"] = signing[row["Signing"]]
            if row["TTL"] != "absent":
                block["tokenTtlSeconds"] = ttl[row["TTL"]]
            if row["Service"] != "absent":
                block["services"] = {"auth": "enforced" if row["Service"] == "disabled" else "bad"}
            yield block

    for value in ("", None, "instance-rsa\0", "x\"\\'\n\t\r\x01", "\u00a0\u200d\u200b\u0301\U000e0001"):
        yield {"tokenSigning": value}
    for value in (0, -1, 1, None, True, [], {}, 1801, 604799, 2**63 - 1, -(2**63), 2**64):
        yield {"tokenTtlSeconds": value}
    for value in ("", "0" * 63, "0" * 65, "f" * 64, "a" * 64, "0" * 64, "9" * 64, "a" * 63 + "g",
                  "a" * 63 + "\0", "a" * 63 + "/", "a" * 63 + ":", "a" * 63 + "`", "a" * 61 + "雪"):
        yield {"apps": [dict(app(), debugTokenSha256=[value])]}
    yield {"apps": [dict(app(), debugTokenSha256=[digest] * 128)]}
    yield {"apps": [dict(app(), debugTokenSha256=[digest] * 129 + [None])]}
    yield {"apps": [{"debugTokenSha256": [None], "enabled": 1}]}
    yield {"apps": [{"debugTokenSha256": 0, "z": True}]}
    yield {"apps": [dict(app(), projectId=""), {"debugTokenSha256": [None]}]}
    yield {"apps": [dict(app(), projectId="", projectNumber="0", appId="")]}
    yield {"apps": [dict(app(), projectNumber="0", appId="")]}
    for number in ("", "0", "0" * 32, "9" * 32, "1" * 33, "1\0", "１２", "1/", "1:", "1a"):
        yield {"apps": [dict(app(), projectNumber=number)]}
    for identity in ("1:1:web:x", "1:1::", "1::web:x", "1:2:web:x", "1:02:web:x", "1:2:web:x:", "1:2:::",
                     "1:2:", "1:2a:web:x", "2:2:web:x", "1:2:web:\0x", "x" * 256, "x" * 257):
        yield {"apps": [dict(app(), appId=identity)]}
    for last in (dict(app(), projectNumber="2"), dict(app(1), projectId="p0"), dict(app(1), projectNumber="1"),
                 dict(app(1), appId="a0"), dict(app(1), projectNumber="1", appId="a0"), dict(app(), appId="next")):
        yield {"apps": [app(), last]}
    yield {"apps": [app(), app(1), dict(app(1), projectNumber="1")]}
    yield {"apps": [app(), app(1), dict(app(1), projectNumber="1", appId="a0")]}
    yield {"apps": [dict(app(), appId="a\0b"), dict(app(), appId="a\0b")]}
    yield {"apps": [dict(app(), appId="a\0b"), dict(app(), appId="a\0c")]}


def value_documents():
    for block in settings():
        yield json.dumps(dict(schemaVersion=1, appCheck=block))
    for members in ('"tokenTtlSeconds":-0', '"tokenTtlSeconds":0,"tokenTtlSeconds":-0',
                    '"tokenTtlSeconds":-0,"tokenTtlSeconds":1800', '"tokenTtlSeconds":1.8e3'):
        yield '{"schemaVersion":1,"appCheck":{' + members + '}}'


def outcome(binary, args, *, native=False):
    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    if args[0] == "config" and result.returncode == 0:
        rows = [row for row in json.loads(result.stdout) if row["key"].startswith("appCheck.")]
        assert any(row["key"] == "appCheck.apps" for row in rows)
        if native:
            by_key = {row["key"]: row for row in rows}
            assert by_key["appCheck.services.database"]["value"] == "off"
            assert by_key["appCheck.enabled"]["effective"].pop("database") == "off"
            rows.remove(by_key["appCheck.services.database"])
        return 0, rows, result.stderr
    return result.returncode, result.stdout, result.stderr


def main():
    native, reference = (Path(arg).resolve() for arg in sys.argv[1:])
    compared = 0
    failures = []
    with tempfile.TemporaryDirectory(prefix="appcheck-text-") as directory:
        path = Path(directory) / "config-α\t\u202e.json"
        ready = Path(directory) / "ready.json"
        show = ["config", "show", "--config", path, "--json"]
        start = ["up", "--config", path, "--only", "appcheck", "--owner-stdin", "--ready-file", ready,
                 "--http-port", "0", "--firestore-port", "0", "--storage-port", "0"]
        for text, message in unknown_keys():
            path.write_text(text)
            expected = (1, b"", f"error: {diagnostic(str(path))}: {diagnostic(message)}\n".encode())
            for args in (show, start):
                for binary in (reference, native):
                    result = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
                    actual = (result.returncode, result.stdout, result.stderr)
                    if ready.exists():
                        raise AssertionError("Unexpected ready file")
                    if binary == reference:
                        assert actual == expected, (message[:90], result.returncode, result.stderr[:180])
                    elif message.startswith("unknown config key appCheck.services."):
                        hint = (b" (supported: auth, firestore, storage, database; callable Functions enforce per function; "
                                b"limited-use token replay protection is not implemented)")
                        assert actual == (1, b"", expected[2][:-1] + hint + b"\n"), (args[0], actual)
                    elif actual != expected:
                        failures.append((args[0], message[:60], len(expected[2]), result.returncode, len(actual[2]), actual[2][:160]))
                compared += 1
        for text in value_documents():
            path.write_text(text)
            expected = outcome(reference, show)
            if expected[0]:
                assert expected[:2] == (1, b"") and expected[2].startswith(f"error: {diagnostic(str(path))}: ".encode()), expected
                assert b"appCheck." in expected[2], expected
                if outcome(reference, start) != expected or ready.exists():
                    raise AssertionError("Unexpected startup result or leftover ready file")
            for args in ([show, start] if expected[0] else [show]):
                actual = outcome(native, args, native=True)
                if actual != expected or ready.exists():
                    failures.append((args[0], text[:130], str(expected)[:220], str(actual)[:220]))
                compared += 1
    assert not failures, (len(failures), failures[:2])
    print(f"{compared} App Check settings and diagnostics matched")


if __name__ == "__main__":
    main()
