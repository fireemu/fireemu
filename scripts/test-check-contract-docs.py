"""Exercise the documentation gate without modifying the checkout."""

import json
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
gate = runpy.run_path(str(ROOT / "scripts/check-contract-docs.py"))


class ContractDocsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ("README.md", "docs/compatibility/README.md", gate["WHY"],
                     gate["PERFORMANCE"], gate["LATEST"]):
            self.write(name, (ROOT / name).read_text(encoding="utf-8"))
        self.write(gate["CONTRACT"], '{"integration":["README.md"],"note":"See docs/compatibility/README.md."}')
        self.write(gate["CAPABILITIES"], '{"feature": "supported"}')

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def reject(self, name, content):
        old = (self.root / name).read_text(encoding="utf-8")
        self.write(name, content)
        try:
            with self.assertRaisesRegex(ValueError, name):
                gate["check"](self.root)
        finally:
            self.write(name, old)

    def test_current_docs(self):
        gate["check"](self.root)

    def test_manifests(self):
        for name in (gate["CONTRACT"], gate["CAPABILITIES"]):
            for broken in ('{', '[]', '{"value":NaN}', '{"x":"crates/fireemu/src/lib.rs"}', '{"x":"docs.local/issues/test.md"}'):
                with self.subTest(name=name, broken=broken):
                    self.reject(name, broken)

    def test_missing_evidence(self):
        for broken in ('{"integration":["missing/file.c"]}', '{"note":"See spec/missing.json#part."}',
                       '{"note":"See other/missing.c."}', '{"scopedDocuments":["absent.md"]}'):
            self.reject(gate["CONTRACT"], broken)

    def test_retired_command(self):
        self.reject("docs/compatibility/README.md", "cargo run -p compat-check")

    def test_headline_drift(self):
        data = json.loads((self.root / gate["LATEST"]).read_text(encoding="utf-8"))
        for name in ("README.md", gate["WHY"], gate["PERFORMANCE"]):
            doc = (self.root / name).read_text(encoding="utf-8")
            values = [data["fireemu"]["version"], data["official"]["firebaseToolsVersion"]]
            if name != "README.md":
                values.extend([data["fireemu"]["profile"], data["fireemu"]["commit"][:9]])
                for metric in ("startupMs", "idleMemoryMiB"):
                    for key in ("officialMedian", "fireemuMedian"):
                        values.append(f'{data["headline"][metric][key]:,.2f}')
            for value in values:
                with self.subTest(name=name, value=value):
                    # Change one occurrence at a time, leaving other mentions intact.
                    offset = doc.index("The daemon cold-start benchmark") if name == "README.md" else 0
                    self.reject(name, doc[:offset] + doc[offset:].replace(value, "obsolete", 1))


if __name__ == "__main__":
    unittest.main()
