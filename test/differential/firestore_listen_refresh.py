"""Compare live Listen fan-out, beyond one HTTP/2 response buffer."""
import csv
import json
from pathlib import Path
import subprocess
import sys

from firestore_webchannel_document import DOCUMENT, daemon


def run(binary, reference, row):
    script = Path(__file__).with_suffix(".mjs")
    with daemon(str(Path(binary).resolve()), row["Profile"], reference) as ready:
        host = ready["environment"]["FIRESTORE_EMULATOR_HOST"]
        return json.loads(subprocess.check_output(["node", script, host, DOCUMENT, row["Order"],
                                                   row["Size"], row["Window"], row["Mode"]], timeout=45))


def main():
    table = Path(__file__).resolve().parents[2] / "verification/pict/listen-refresh.tsv"
    with table.open() as source:
        for row in csv.DictReader(source, delimiter="\t"):
            print(*row.values(), flush=True)
            expected = run(sys.argv[2], True, row)
            actual = run(sys.argv[1], False, row)
            assert actual == expected, row
            for stream in expected:
                for snapshot in stream:
                    assert snapshot == list(range(1, len(snapshot) + 1)), row


if __name__ == "__main__":
    main()
