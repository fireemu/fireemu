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
                    assert not ready.exists()
                    if binary == reference:
                        assert actual == expected, (message[:90], result.returncode, result.stderr[:180])
                    elif actual != expected:
                        failures.append((args[0], message[:60], len(expected[2]), result.returncode, len(actual[2]), actual[2][:160]))
                compared += 1
    assert not failures, (len(failures), failures[:2])
    print(f"{compared} App Check text diagnostics matched byte for byte")


if __name__ == "__main__":
    main()
