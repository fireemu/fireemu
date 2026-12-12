"""Compare Firestore RunQuery syntax errors on the public listener."""
import argparse
import csv
import json
from pathlib import Path

from firestore_create_collection_id import DOCS, server
from firestore_webchannel_document import request

CASES = {
    "Compact": (b"", b"{not json", b""),
    "Offset": (b" \t", b"{\n$field42 \t7 trailing", b"\n"),
    "Window": (b" " * 3, b"{a_long_first_member_name another_long_unquoted_token", b" " * 23),
    "ClipUTF8": (b"", b"{a b" + b"x" * 18 + "é".encode(), b""),
    "EmbeddedNul": (b"", b"{a b\x00", b""),
    "MalformedUTF8": (b"", b"{a b\xf0\x90\x80=\xed\xa0\x80\xe0\xa0!", b""),
}
MESSAGE_PREFIX = "Invalid JSON payload received. Expected : between key:value pair."


def syntax_body(layout):
    before, malformed, after = CASES[layout]
    return before + malformed + after


def exercise(host, row):
    shape, layout = row["Request"], row["Layout"]
    if shape == "MissingColon":
        body = syntax_body(layout)
    else:
        before, _, after = CASES[layout]
        body = before + (b"{}" if shape == "EmptyObject" else
                         b'{"structuredQuery":{"from":[{"collectionId":"items"}]}}') + after
    status, headers, raw = request(host, "POST", DOCS + ":runQuery", body)
    parsed = json.loads(raw)
    assert headers["content-type"].startswith("application/json"), headers
    assert isinstance(parsed, list) and len(parsed) == 1, parsed
    if shape != "ValidQuery":
        assert status == 400, (status, parsed)
        assert parsed[0]["error"]["code"] == 400, parsed
        assert parsed[0]["error"]["status"] == "INVALID_ARGUMENT", parsed
        if shape == "EmptyObject":
            assert parsed[0]["error"]["message"] == "only structured queries are supported", parsed
    else:
        assert status == 200 and "readTime" in parsed[0], (status, parsed)
    return status, parsed


def compare(native, reference, rows):
    differences = []
    for profile in ("emulator", "strict"):
        cases = [row for row in rows if row["Profile"] == profile]
        with server(reference, profile, True) as oracle:
            expected = [exercise(oracle, row) for row in cases]
        with server(native, profile, False) as target:
            actual = [exercise(target, row) for row in cases]
        for row, want, have in zip(cases, expected, actual):
            if row["Request"] == "MissingColon":
                message = want[1][0]["error"]["message"]
                assert message.startswith(MESSAGE_PREFIX + "\n") and message.endswith("^"), (row, want)
                if row["Layout"] == "Compact":
                    assert message == MESSAGE_PREFIX + "\n{not json\n     ^", want
            if want != have:
                differences.append((row, want, have))
    for mismatch in differences:
        print(json.dumps(mismatch, ensure_ascii=False))
    assert not differences, f"{len(differences)} of {len(rows)} Firestore REST rows differ"
    print(f"{len(rows)} Firestore REST parse and control rows match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    table = Path(__file__).resolve().parents[2] / "verification/pict/firestore-rest-json-syntax.tsv"
    with table.open() as stream:
        rows = list(csv.DictReader(stream, delimiter="\t"))
    compare(args.native.resolve(), args.reference.resolve(), rows)


if __name__ == "__main__":
    main()
