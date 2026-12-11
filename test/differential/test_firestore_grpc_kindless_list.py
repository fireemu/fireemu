import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import firestore_grpc_kindless_list


class ComparisonResultTest(unittest.TestCase):
    def test_reports_pict_or_rules_mismatch(self):
        table = [{"Profile": "Strict", "Parent": "Root", "Collection": "Omitted", "Options": "Default"}]
        expected = {"1": [0, ["a/x"]], "strict-rules": [0, 7], "emulator-rules": [0, 7]}
        for mismatch in (None, "1", "strict-rules", "emulator-rules"):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as temp:
                actual = expected.copy()
                if mismatch is not None:
                    actual[mismatch] = [12, "Unimplemented"]
                output = Path(temp) / "comparison.json"
                with contextlib.redirect_stdout(io.StringIO()):
                    code = firestore_grpc_kindless_list.report(table, expected, actual, output)
                self.assertEqual(code, int(mismatch is not None))
                results = json.loads(output.read_text())
                self.assertEqual(len(results), 3)
                self.assertEqual([str(r["row"]) for r in results if not r["matches"]],
                                 [] if mismatch is None else [mismatch])


if __name__ == "__main__":
    unittest.main()
