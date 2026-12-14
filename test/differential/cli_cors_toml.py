"""Compare Storage CORS declaration order and grouping across TOML table arrays."""
import csv
import json
from pathlib import Path
import sys
import tempfile

from cli_toml_number import outcome


def main(native, reference):
    table = Path(__file__).resolve().parents[2] / "verification/pict/cli-cors-toml.tsv"
    with tempfile.TemporaryDirectory() as directory, table.open() as stream:
        path = Path(directory) / "settings.toml"
        for count, row in enumerate(csv.DictReader(stream, delimiter="\t"), 1):
            profile = row["Profile"]
            text = "schemaVersion = 1\n" + ("productionExact = true\n" if profile == "exact" else f'profile = "{profile}"\n')
            names = {"one": "a", "pair": "aa", "buckets": "ba", "interleaved": "bab"}[row["Rows"]]
            methods = {"get": ["GET"], "getpost": ["GET", "POST"], "head": ["HEAD"]}[row["Methods"]]
            for i, name in enumerate(names):
                key = {"basic": 'storage.cors."', "literal": "storage.cors.'", "mixed": '"storage".\'cors\'."'}[row["Quotes"]]
                text += f'[[{key}demo-{name}.appspot.com{key[-1]}]]\n'
                text += f'origin = ["https://example{i}.org"]\nmethod = {json.dumps(methods)}\nmaxAgeSeconds = {i + 1}\n'
            path.write_text(text)
            expected, actual = (outcome(cli, path, "storage.cors") for cli in (reference, native))
            assert expected[0] == int(profile == "emulator"), (row, expected)
            if not expected[0]:
                result = json.loads(expected[1])[0]["value"]
                assert sum(map(len, result.values())) == len(names)
            assert expected == actual, (row, expected, actual)
        for key in ('storage.cors."demo-a.appspot.com".extra', 'storage.other."demo-a.appspot.com"'):
            path.write_text(f"schemaVersion = 1\n[[{key}]]\n")
            # A table of arrays anywhere is valid TOML; the configuration reader refuses it exactly as the reference.
            expected, actual = (outcome(cli, path, "storage.cors") for cli in (reference, native))
            assert expected[:2] == (1, b"") and actual == expected, (key, expected, actual)
            count += 1
    print(f"{count} Storage CORS table cases match")


if __name__ == "__main__":
    main(*sys.argv[1:])
