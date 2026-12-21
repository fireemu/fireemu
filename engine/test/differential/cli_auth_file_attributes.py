"""Compare the original and published forms of account preferences in Auth files."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import tempfile

from cli_auth_activity_times import snapshot
from cli_auth_exact_sidecar import profile
from cli_auth_file_defaults import lookup
from cli_auth_file_roundtrip import ACCOUNT, ROOT, launch, running
from cli_auth_mfa_artifact import ACCOUNTS_PATH, seed

VALUES = {
    "Blank": "", "Empty": " { } ", "Padded": ' { "theme" : "night" } ',
    "Nested": '{"z":[true,{"b":2,"a":1}],"a":null}', "Duplicate": '{"theme":1,"theme":2}',
    "Escapes": r'{"preferences":"a\n\t\b\f\r\u001d\"\\b"}', "Unicode": '{"色":"緑","size":"大"}',
    "Decimal": '{"width":1.0,"height":-0.5}', "Exponent": '{"v":[1e-4,1e-5,1e-6,-0.0,1.2e-7,1e15,1e16,1.2e20]}',
    "Thousand": '{"x":"' + "é" * 496 + '"}', "Over": '{"x":"' + "é" * 496 + 'a"}',
    "EmptyName": '{"":1}', "Reserved": '{"email":"none"}', "Malformed": '{', "Trailing": "{}x",
    "Array": "[]", "Null": None, "Object": {"theme": "day"},
    "Deep": '{"preferences":' + '[' * 63 + '0' + ']' * 63 + '}',
    "TooDeep": '{"preferences":' + '[' * 64 + '0' + ']' * 64 + '}',
    "Overflow": '{"ratio":[-1e309,1e309,{"x":1e309}]}',
    "Expansion": '{"x":"' + r'\b' * 496 + '"}',
}
# Gson's lenient spellings, which the management API keeps as they were sent (recorded 2026-12-17). The reference does not
# read all of them, so only the C side is asked: it shows the text of the file, and publishes its meaning as any other.
LENIENT = {"Quotes": ("{'theme':night;size=>1.2.3}", '{"size":"1.2.3","theme":"night"}'),
           "Comment": ("/*c*/{theme:[1,]}", '{"theme":[1,null]}'), "Guard": (")]}'\n{\"n\":1x}", '{"n":"1x"}')}
INVALID = {"TooDeep", "Over", "EmptyName", "Reserved", "Malformed", "Trailing", "Array", "Null", "Object"}


def observe(root, engine, case):
    root.mkdir()
    config, source, output = root / "config.json", root / "source", root / "published"
    profile(config, case["Profile"])
    seed(source, [])
    seed(output, [])
    name = case["Attributes"]
    row = ACCOUNT.copy()
    if name != "Missing":
        row["customAttributes"] = LENIENT[name][0] if name in LENIENT else VALUES[name]
    rows = [row]
    if case["Position"] != "Only":
        rows.insert(0 if case["Position"] == "Last" else 1, {"localId": "other"})
    data = source / ACCOUNTS_PATH
    data.write_text(json.dumps({"kind": "identitytoolkit#DownloadAccountResponse", "users": rows}))
    before, prior = snapshot(source), snapshot(output)
    flags = ["--import", str(source), "--export-on-exit", str(output)]
    if name in INVALID:
        ready = root / "ready.json"
        result = subprocess.run(launch(*engine, config, ready, flags, None), cwd=root, input=b"",
                                capture_output=True, timeout=10)
        if result.returncode != 1 or ready.exists():
            raise AssertionError((case, result.returncode))
        reason = b"--import" if engine[1] else b"cannot import Auth accounts:"
        assert reason in result.stderr, (case, result.stderr)
        assert snapshot(source) == before and snapshot(output) == prior
        return None
    with running(*engine, config, flags, None) as address:
        original = lookup(address)
        assert snapshot(output) == prior
    assert snapshot(source) == before
    saved = json.loads((output / ACCOUNTS_PATH).read_text())
    if name == "Expansion":
        ready = root / "retry-ready.json"
        result = subprocess.run(launch(*engine, config, ready, ["--import", str(output)], None),
                                cwd=root, input=b"", capture_output=True, timeout=10)
        if result.returncode != 1 or ready.exists():
            raise AssertionError((case, result.returncode))
        assert (b"--import" if engine[1] else b"cannot import Auth accounts:") in result.stderr
        restored = "refused"
    else:
        with running(*engine, config, ["--import", str(output)], None) as address:
            restored = lookup(address)
    return original, saved, restored


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native", type=Path)
    parser.add_argument("reference", type=Path)
    parser.add_argument("--required-cases", action="store_true")
    args = parser.parse_args()
    table = "cli-auth-file-attributes" + (".seed" if args.required_cases else "") + ".tsv"
    with (ROOT / "verification/pict" / table).open() as stream:
        cases = list(csv.DictReader(stream, delimiter="\t"))
    differences = []
    with tempfile.TemporaryDirectory(prefix="auth-file-attributes-") as tmp:
        for n, case in enumerate(cases):
            rust = observe(Path(tmp) / f"rust-{n}", (args.reference.resolve(), True), case)
            try:
                native = observe(Path(tmp) / f"native-{n}", (args.native.resolve(), False), case)
            except RuntimeError as error:
                native = str(error)[:180]
            if rust != native:
                differences.append((case, rust, native))
        for n, (name, (text, meaning)) in enumerate(LENIENT.items()):
            case = {"Profile": "Strict", "Position": "Only", "Attributes": name}
            original, saved, restored = observe(Path(tmp) / f"lenient-{n}", (args.native.resolve(), False), case)
            assert original["customAttributes"] == text, (name, original)
            assert saved["users"][0]["customAttributes"] == restored["customAttributes"] == meaning, (name, saved, restored)
    for item in differences:
        print(item)
    assert not differences, f"{len(differences)} of {len(cases)} Auth file attribute cases differ"
    print(f"{len(cases)} account attribute file cases match, and {len(LENIENT)} lenient texts come back")


if __name__ == "__main__":
    main()
