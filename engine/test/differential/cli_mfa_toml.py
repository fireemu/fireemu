"""Compare TOML provider tables with the same MFA settings written inline."""
import csv
import json
from pathlib import Path
import sys
import tempfile

from cli_toml_number import outcome


def document(row):
    quote = {"basic": '"', "literal": "'", "plain": ""}[row["Quote"]]
    key = ".".join(quote + part + quote for part in ("auth", "mfa", "providerConfigs"))
    number = {"zero": 0, "middle": 3, "high": 10, "over": 11}[row["Window"]]
    setting = f"adjacentIntervals = {number}"
    value = {"child": f"[{key}.totpProviderConfig]\n{setting}", "dotted": f"totpProviderConfig.{setting}",
             "inline": "totpProviderConfig = { " + setting + " }"}[row["Format"]]
    return (f'schemaVersion = 1\nprofile = "{row["Profile"]}"\n[auth.mfa]\nstate = "ENABLED"\n'
            f'[[{key}]]\nstate = "ENABLED"\n{value}\n')


def main(native, rust):
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli-mfa-toml.tsv"
    with tempfile.TemporaryDirectory() as tmp, table.open() as stream:
        path = Path(tmp) / "settings.toml"
        for count, row in enumerate(csv.DictReader(stream, delimiter="\t"), start=1):
            path.write_text(document(row))
            expected, actual = (outcome(cli, path, "auth.mfa.providerConfigs") for cli in (rust, native))
            assert expected[0] == int(row["Window"] == "over"), (row, expected)
            if not expected[0]:
                assert len(json.loads(expected[1])) == 1
            assert actual == expected, (row, expected, actual)
        doc = document(dict(Profile="strict", Format="child", Window="middle", Quote="plain"))
        for extra in ("[auth.mfa.providerConfigs]", "[auth.mfa.providerConfigs.totpProviderConfig]",
                      "adjacentIntervals = 1", "[[auth.mfa.providerConfigs]"):
            path.write_text(doc + extra + "\n")
            for cli in (rust, native):
                assert outcome(cli, path, "auth.mfa.providerConfigs")[:2] == (1, b""), extra
            count += 1
        for key in ("other.mfa.providerConfigs", "auth.other.providerConfigs", "auth.mfa.other",
                    "auth.mfa.providerConfigs.extra"):
            path.write_text(f"schemaVersion = 1\n[[{key}]]\n")
            # A table of arrays anywhere is valid TOML; the configuration reader refuses it exactly as the reference.
            expected, actual = (outcome(cli, path, "auth.mfa.providerConfigs") for cli in (rust, native))
            assert expected[:2] == (1, b"") and actual == expected, (key, expected, actual)
            count += 1
    print(f"{count} MFA provider table cases match")


if __name__ == "__main__":
    main(*sys.argv[1:])
