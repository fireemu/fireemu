"""Compare finite Auth attribute numbers before publication, in the artifact and after reimport."""

import argparse
import csv
from decimal import Decimal
import json
from pathlib import Path
import random
import tempfile
from unittest.mock import patch

from cli_auth_file_attributes import VALUES, observe
from cli_auth_file_roundtrip import ROOT

NUMBERS = {
    "Midpoint": ["1.00000762939453125"],
    "UpperEven": ["1.00002288818359375"],
    "Neighbors": ["1.000007629394531", "1.0000076293945315"],
    "Tenths": ["562949953421312.25"],
    "Scientific": ["0.000061511993408203125"],
    "Ordinary": ["0.0", "1.2", "12.0", "1.2e20", "5e-324", "1.7976931348623157e308"],
}


def attributes(case, rng):
    name = case["Value"]
    if name == "Random":
        # Bias towards exact binary fractions with a midpoint at the 16th fractional digit.
        numbers = [str(Decimal(rng.randrange(131073, 262144, 2)) / 131072) for _ in range(16)]
        numbers += [repr(rng.random()) for _ in range(16)]
    else:
        numbers = NUMBERS[name]
    sign = "-" if case["Sign"] == "Negative" else ""
    text = ",".join(sign + number for number in numbers)
    if len(numbers) > 1:
        text = "[" + text + "]"
    if case["Shape"] == "Nested":
        text = '[{"x":' + text + '}]'
    return '{"v":' + text + '}'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "cli-auth-attribute-numbers" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / table).open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    rng = random.Random(0xF64)
    with tempfile.TemporaryDirectory(prefix="auth-attribute-numbers-") as tmp:
        for n, case in enumerate(cases):
            text = attributes(case, rng)
            row = dict(case, Attributes="Numbers", Position="Only")
            with patch.dict(VALUES, Numbers=text):
                rust = observe(Path(tmp) / f"rust-{n}", (args.reference.resolve(), True), row)
                native = observe(Path(tmp) / f"native-{n}", (args.native.resolve(), False), row)
            original, saved, restored = rust
            published = saved["users"][0]["customAttributes"]
            assert original["customAttributes"] == text, case
            assert json.loads(published) == json.loads(text), case
            assert restored["customAttributes"] == published, case
            if case["Value"] == "Midpoint":
                assert published == text.replace("53125", "5313"), (case, published)
            assert native == rust, (case, published, native[1]["users"][0]["customAttributes"])
    print(f"{len(cases)} finite Auth attribute number cases match")


if __name__ == "__main__":
    main()
