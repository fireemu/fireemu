"""Compare TOML number conversion, source positions and schema diagnostics with the Rust CLI."""
import csv
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile


TABLE = Path(__file__).resolve().parents[2] / "verification/pict/cli-toml-number.tsv"
SECTIONS = {
    "httpPort": "daemon",
    "maxGlobalConcurrency": "functions",
    "maxStoredBytes": "storage",
    "deletedDatabaseIdCooldownSeconds": "firestore",
}
TOKENS = {
    "decimal": "8080", "hex": "0x1f90", "octal": "0o17_620", "binary": "0b1_1111_1001_0000",
    "signed": "+8_080", "negativeZero": "-0", "fraction": "-8_080.2_5", "wholeFloat": "8080.0",
    "exponent": "+8.0_8E+0_3", "subnormal": "-1e-400", "signedMin": "-9_223_372_036_854_775_808",
    "signedMax": "0x7fff_FFFF_ffff_FFFF", "tooLarge": "0x8000000000000000", "signedHex": "-0x1f90",
    "misplaced": "1__2", "infinity": "+inf", "nan": "-nan",
}


def document(field, token, layout="table"):
    section = SECTIONS[field]
    assignment = f"{field} = {token}"
    value = {
        "table": f"[{section}]\n{assignment}",
        "dotted": f"{section}.{assignment}",
        "inline": f"{section} = {{ {assignment} }}",
    }[layout]
    return f"schemaVersion = 1\n{value} # number\n", f"{section}.{field}"


def cases():
    with TABLE.open(newline="") as source:
        for row in csv.DictReader(source, delimiter="\t"):
            yield document(row["Field"], TOKENS[row["Token"]], row["Layout"])

    for token in (
        "0", "+0", "0x0", "0o000", "0b0_0", "0xffff", "0x1_0000", "0x1F_90", "0o17620", "+0.0",
        "-0.0", "-0e0", "1.20e-1_0", "1e-323", "1e+308", "1.0e309", "9223372036854775808.0",
        "nan", "inf", "-inf", "+nan", "0x", "0b", "0o", "+0b1", "-0o1", "0X1", "0B1", "0O7",
        "0b2", "0xG", "0o8", "0x_1", "0xa__b", "0b1_", "0o7_", "0_1", "01", "-01", "+00.1",
        "_1", "1_", "1_.0", "1._0", "1e_2", "1e+_2", "1.2_", "1e2_", "1.", ".1", "1e", "1e+",
        "1.0.0", "1e2e3", "+", "-", "-9223372036854775809", "18446744073709551615",
        "18446744073709551616", "0x10000000000000000", str(2**127), str(2**128 - 1), str(2**128),
        str(-(2**127)), str(-(2**127) - 1), "", "+-1", "-+1", "++1", "--1", "NaN", "+INF", "-Inf", "nanx",
        "0a", "09", "e1", "1._", "1e_", "1e_9", "1e_a", "1e+_", "1.0e", "0b1_2", "0o7_8", "0x+1", "0x1-1",
    ):
        yield document("httpPort", token)

    for token in ("0x1", "0b1", "0o1", "+1", "1.0", "1e0"):
        yield f"schemaVersion = {token}\n[daemon]\nhttpPort = 8_080\n", "daemon.httpPort"
    yield "schemaVersion = 1\n[daemon]\nhttpPort = [0x1, -inf]\n", "daemon.httpPort"

    yield 'schemaVersion = 1\n"x." = [nan]\ny = { k = [42] }\n', "daemon.httpPort"
    yield 'schemaVersion = 1\n"α" = 1__2\n', "daemon.httpPort"
    yield 'schemaVersion = 1\na = nan\nb = [nan, -inf]\n', "daemon.httpPort"

    rng = random.Random(793)
    for _ in range(36):
        value = rng.randrange(0, 65537)
        token = rng.choice([f"{value:#_x}", f"{value:#_b}", f"{value:#_o}", f"+{value:_}", f"-{value:_}.0",
                            f"{value:_}.1_5e-0_3"])
        yield document(rng.choice(tuple(SECTIONS)), token, rng.choice(["table", "dotted", "inline"]))


def outcome(binary, path, key):
    result = subprocess.run([binary, "config", "show", "--config", path, "--json"], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10)
    if result.returncode:
        return result.returncode, result.stdout, result.stderr
    rows = [row for row in json.loads(result.stdout) if row["key"] == key]
    return 0, json.dumps(rows, sort_keys=True), result.stderr


def main(native, reference):
    failures = []
    with tempfile.TemporaryDirectory(prefix="cli-toml-number-") as root:
        path = Path(root) / "fireemu.toml"
        for count, (text, key) in enumerate(cases(), start=1):
            path.write_text(text)
            expected = outcome(reference, path, key)
            if expected[0]:
                assert expected[:2] == (1, b"") and expected[2].startswith(f"error: {path}:".encode()), (text, expected)
            else:
                rows = json.loads(expected[1])
                assert len(rows) == 1 and type(rows[0]["value"]) is int, (text, expected)
            actual = outcome(native, path, key)
            if actual != expected:
                failures.append((text, expected, actual))
    assert not failures, (len(failures), failures[:3])
    print(f"{count} TOML configuration numbers and diagnostics matched")


if __name__ == "__main__":
    main(*sys.argv[1:])
