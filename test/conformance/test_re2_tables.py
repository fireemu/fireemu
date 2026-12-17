"""Check the generated inputs to the two verified binary searches."""

import ast
from pathlib import Path
import re
import unittest


GENERATED = Path(__file__).resolve().parents[2] / "native/re2/generated"


def rows(source, name):
    body = source.split(f"{name}[] = {{", 1)[1].split("};", 1)[0]
    body = re.sub(r"(?<=[0-9A-F])U\b", "", body)
    return ast.literal_eval("[" + body.replace("{", "(").replace("}", ")") + "]")


class SearchTables(unittest.TestCase):
    def check_ranges(self, ranges):
        previous = -1
        for lo, hi in ranges:
            self.assertLess(previous, lo)
            self.assertLessEqual(lo, hi)
            self.assertLessEqual(hi, 0x10FFFF)
            previous = hi

    def test_group_ranges(self):
        source = (GENERATED / "femu_re2_groups.h").read_text()
        ranges = rows(source, "group_ranges")
        groups = rows(source, "unicode_groups")
        self.assertTrue(groups)
        for name, start, count, folded_start, folded_count in groups:
            for offset, size in [(start, count), (folded_start, folded_count)]:
                with self.subTest(group=name, offset=offset):
                    self.assertTrue(0 <= offset <= 65535 and 0 <= size <= 65535)
                    self.assertLessEqual(offset + size, len(ranges))
                    self.check_ranges(ranges[offset:offset + size])

    def test_fold_permutation(self):
        table = rows((GENERATED / "femu_re2_groups.h").read_text(), "fold_next")
        self.check_ranges((cp, cp) for cp, _ in table)
        self.assertEqual(sorted(cp for _, cp in table), [cp for cp, _ in table])
        self.assertTrue(all(cp != successor for cp, successor in table))
        self.assertEqual({successor for cp, successor in table if cp < 128 <= successor}, {0x17F, 0x212A})

    def test_unicode_tables(self):
        source = (GENERATED / "femu_re2_unicode.h").read_text()
        names = re.findall(r"static const femu_re2_uni_(?:map|range)_t (\w+)\[\]", source)
        self.assertTrue({"femu_re2_uni_lower_map", "femu_re2_uni_upper_map"} <= set(names))
        for name in names:
            with self.subTest(table=name):
                table = rows(source, name)
                self.assertIn(f"#define {name.upper()}_COUNT {len(table)}U", source)
                if name.endswith("_map"):
                    self.check_ranges((cp, cp) for cp, _, _ in table)
                    for _, size, mapping in table:
                        self.assertTrue(1 <= size <= len(mapping) <= 3)
                else:
                    self.check_ranges(table)


if __name__ == "__main__":
    unittest.main()
