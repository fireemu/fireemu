"""Check the TOML 1.1 manifest independently of configuration policy."""
import json

from compare_toml_library import ROOT, run, normalize


def main():
    suite = ROOT / "test/external/toml-test/tests"
    names = (suite / "files-toml-1.1.0").read_text().splitlines()
    cases = [(n, (suite / n).read_bytes()) for n in names if n.endswith(".toml")]
    payload = "".join(f"{n}\t{data.hex()}\n" for n, data in cases).encode()
    errors = []
    valid = 0
    for (name, _), row in zip(cases, run([ROOT / "build/conformance/toml_library_driver"], payload, cases)):
        doc = row["document"] or {}
        if name.startswith("valid/"):
            valid += 1
            expected = json.loads((suite / name).with_suffix(".json").read_bytes())
            if not doc.get("ok") or normalize(doc.get("value")) != normalize(expected):
                errors.append(name)
        elif doc.get("ok"):
            errors.append(name)
    print(f"{valid} valid, {len(cases)-valid} invalid, {len(errors)} differences", errors[:10])
    return bool(errors)


if __name__ == "__main__":
    raise SystemExit(main())
