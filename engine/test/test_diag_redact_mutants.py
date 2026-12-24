"""Breaks the redaction kernels of the diagnostic bundle on purpose and checks that each break is noticed.

    python3 -B test/test_diag_redact_mutants.py            compiles each broken header with the checks below (seconds)
    python3 -B test/test_diag_redact_mutants.py --prove    asks F* to refuse each one (minutes; needs the PAL toolchain)

The unchanged header goes through the same path as a control, so a harness that refuses everything fails too.
"""

import concurrent.futures
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ENGINE = Path(__file__).resolve().parent.parent
HEADER = ENGINE / "native/io/femu_diag_redact.h"
INCLUDES = [ENGINE / "native" / part for part in ("io", "base", "runtime", "services", "wire", "json")]

# (name, label that proves the kernel, exact text, what replaces it)
MUTANTS = [
    ("opaque: digits are not opaque", 1, "if (c >= 48U && c <= 57U) return true;", "if (c >= 49U && c <= 57U) return true;"),
    ("opaque: both alphabets are one", 1, "if (wide) return c == 43U", "if (!wide) return c == 43U"),
    ("runs: one byte too few", 1, "size_t p = i, left = need;", "size_t p = i, left = need > 0U ? need - 1U : 0U;"),
    ("runs: a run at the end is not one", 1, "if (p >= len) return false;\n    if (!femu_diag_opaque",
     "if (p + 1U >= len) return false;\n    if (!femu_diag_opaque"),
    ("separated: `=` separates nothing", 1, "if (c == 58U || c == 61U || c == 37U) return true;",
     "if (c == 58U || c == 37U) return true;"),
    ("separated: a key needs a separator", 1, "    p = p + 1U;\n  }\n  return key;", "    p = p + 1U;\n  }\n  return false;"),
    ("letter: capitals differ", 1, "return femu_svc_lower(s[p]) == want;", "return s[p] == want;"),
    ("named: the separator is not looked for", 1, "if (want == 1U) return femu_diag_separated(s, len, p, key);",
     "if (want == 1U) return true;"),
    ("listed: only the first name counts", 2, "    a = end + 1U;\n", "    a = n;\n"),
    ("bearer: never", 2, "if (len - i < 6U) return false;", "if (len - i < 600U) return false;"),
    ("bearer: capitals differ", 2, "if (femu_svc_lower(s[i]) != 98U) return false;", "if (s[i] != 98U) return false;"),
    ("secret: bearer is skipped", 2, "  if (femu_diag_bearer(s, len, i)) return true;\n", ""),
    ("secret: names are skipped", 2, "  if (femu_diag_listed(t, n, s, len, i, key)) return true;\n", ""),
    ("secret: runs are skipped", 2, "  if (femu_diag_runs(s, len, i, 40U, false)) return true;\n", ""),
    ("secret: a longer run is needed", 2, "femu_diag_runs(s, len, i, 40U, false)", "femu_diag_runs(s, len, i, 41U, false)"),
    ("secret: wide runs are skipped", 2, "return femu_diag_runs(s, len, i, 64U, true);", "return false;"),
    ("cut: the first byte of the secret is shown", 2, "if (femu_diag_secret(t, n, s, len, i, key)) return i;",
     "if (femu_diag_secret(t, n, s, len, i, key)) return i + 1U;"),
    ("cut: everything is shown", 2, "if (femu_diag_secret(t, n, s, len, i, key)) return i;",
     "if (femu_diag_secret(t, n, s, len, i, key)) return len;"),
    ("cut: the first byte is not looked at", 2, "  size_t i = 0U;\n  while (i < len)\n    _invariant(i <= len && n <= t._length",
     "  size_t i = len > 0U ? 1U : 0U;\n  while (i < len)\n    _invariant(i <= len && n <= t._length"),
    ("carry: a value on the next line is shown", 3, "return cut ? 1U : 0U;", "return 0U;"),
    ("carry: a PEM block ends by itself", 3, "if (begins || held == 2U) return 2U;", "if (begins) return 2U;"),
    ("withheld: never", 3, "return held != 0U;", "return false;"),
    ("value_form: a text goes out as it is", 3, "if (text) return 1U;", "if (text) return 0U;"),
    ("refusal: the token is not asked for", 3, "if (!token) return 403U;", "if (!token && !get) return 403U;"),
]

DRIVER = r"""
#include <stdio.h>
#include <string.h>
#include "femu_diag_redact.h"
static const uint8_t names[] = FEMU_DIAG_NAMES;
static size_t shown(const char *s, bool key) { return femu_diag_cut(names, sizeof names - 1U, (const uint8_t *)s, strlen(s), key); }
static int bad;
#define EXPECT(e) do { if (!(e)) { printf("line %d: %s\n", __LINE__, #e); bad = 1; } } while (0)
int main(void) {
  EXPECT(shown("Bearer secret-jwt-123", false) == 0U);
  EXPECT(shown("x bEARER y", false) == 2U);
  EXPECT(shown("x bearer", false) == 2U && shown("x beare", false) == 7U);
  EXPECT(shown("a oobCode=oob-secret", false) == 2U);
  EXPECT(shown("a APIKEY=AIzaSecret", false) == 2U);
  EXPECT(shown("a password hunter2", false) == 2U);
  EXPECT(shown("a controlToken", false) == 2U);
  EXPECT(shown("a whsec_x", false) == 2U);
  EXPECT(shown("a token = x", false) == 2U && shown("a token: x", false) == 2U && shown("a token%3Dx", false) == 2U);
  EXPECT(shown("a token } x", false) == 11U && shown("token", false) == 5U && shown("token", true) == 0U);
  EXPECT(shown("a token \t\"'\\ : x", false) == 2U);
  static const char *const near[] = {"a b", "aearer x", "baarer x", "beerer x", "beaeer x", "bearar x", "beareX x", "a tokenx:"};
  for (size_t i = 0U; i < sizeof near / sizeof *near; i++) EXPECT(shown(near[i], false) == strlen(near[i]));
  /* Nothing past the length is looked at, neither of the text nor of the table. */
  const uint8_t *past = (const uint8_t *)"a password bearer token: 0000000000000000000000000000000000000000x";
  EXPECT(femu_diag_cut(names, sizeof names - 1U, past, 9U, false) == 9U);
  EXPECT(femu_diag_cut(names, sizeof names - 1U, past + 11U, 5U, false) == 5U);
  EXPECT(femu_diag_cut(names, sizeof names - 1U, past + 18U, 5U, false) == 5U);
  EXPECT(femu_diag_cut(names, sizeof names - 1U, past + 25U, 39U, false) == 39U);
  EXPECT(femu_diag_cut(names, sizeof names - 1U, past, 1U, false) == 1U && !femu_diag_bearer(past, 1U, 1U));
  EXPECT(!femu_diag_secret(names, sizeof names - 1U, past, 2U, 2U, false));
  EXPECT(femu_diag_cut(names, sizeof names - 1U, (const uint8_t *)"some words bearer", 15U, false) == 15U);
  const uint8_t *table = (const uint8_t *)"ab\0zz\0";
  EXPECT(femu_diag_listed(table, 6U, (const uint8_t *)"zz", 2U, 0U, false));
  for (size_t n = 3U; n < 6U; n++) EXPECT(!femu_diag_listed(table, n, (const uint8_t *)"zz", 2U, 0U, false));
  EXPECT(!femu_diag_named(table, 2U, 0U, (const uint8_t *)"ab", 2U, 0U, false));
  /* The marks of the table are no letters of a name. */
  EXPECT(!femu_diag_letter((const uint8_t *)"\0\1\2", 3U, 0U, 0U) && !femu_diag_letter((const uint8_t *)"\0\1\2", 3U, 1U, 1U));
  EXPECT(femu_diag_letter((const uint8_t *)"\0\1\2", 3U, 2U, 2U));
  for (unsigned c = 0U; c < 256U; c++) {
    bool alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    EXPECT(femu_diag_opaque((uint8_t)c, false) == (alnum || c == '-' || c == '_'));
    EXPECT(femu_diag_opaque((uint8_t)c, true) == (alnum || c == '+' || c == '/' || c == '='));
  }
  for (unsigned b = 0U; b < 8U; b++) {
    bool error = b & 1U, raw = b & 2U, warning = b & 4U;
    EXPECT(femu_diag_log_list(error, raw, warning) == (error || raw ? 1U : warning ? 2U : 0U));
  }
  for (uint32_t at = 0U; at < 4U; at++)
    for (uint32_t list = 0U; list < 3U; list++) EXPECT(femu_diag_listing(at, 2U, list, 1U) == (at >= 2U && list == 1U));
  EXPECT(femu_diag_index_left(0U, false) == 0U && femu_diag_index_left(0U, true) == 1U);
  EXPECT(femu_diag_index_left(7U, false) == 7U && femu_diag_index_left(7U, true) == 7U);
  char run[80];
  for (size_t n = 38U; n < 70U; n++) {
    memset(run, '0', sizeof run); run[n] = 0;
    EXPECT(shown(run, false) == (n >= 40U ? 0U : n));
    for (size_t i = 5U; i < n; i += 10U) run[i] = '_';
    EXPECT(shown(run, false) == (n >= 40U ? 0U : n));
    for (size_t i = 5U; i < n; i += 10U) run[i] = '+';
    EXPECT(shown(run, false) == (n >= 64U ? 0U : n));
  }
  for (uint32_t held = 0U; held < 3U; held++)
    for (unsigned b = 0U; b < 8U; b++) {
      bool cut = b & 1U, begins = b & 2U, ends = b & 4U;
      EXPECT(femu_diag_carry(held, cut, begins, ends) == (ends ? 0U : begins || held == 2U ? 2U : cut ? 1U : 0U));
      EXPECT(femu_diag_withheld(cut, held) == (cut && held > 0U));
    }
  EXPECT(femu_diag_value_form(true, false, false) == 1U && femu_diag_value_form(false, true, false) == 2U);
  EXPECT(femu_diag_value_form(false, false, true) == 3U && femu_diag_value_form(false, false, false) == 0U);
  EXPECT(femu_diag_refusal(false, true) == 403U && femu_diag_refusal(false, false) == 403U);
  EXPECT(femu_diag_refusal(true, false) == 405U && femu_diag_refusal(true, true) == 0U);
  return bad;
}
"""


def broken(source, old, new):
    if source.count(old) != 1:
        raise AssertionError(f"{source.count(old)} places hold {old!r}")
    return source.replace(old, new)


class Checked(unittest.TestCase):
    def test_every_break_is_noticed(self):
        source = HEADER.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="femu-diag-mutants-") as root:

            def verdict(item):
                index, text = item
                home = Path(root, str(index))
                home.mkdir()
                (home / HEADER.name).write_text(text, encoding="utf-8")
                (home / "driver.c").write_text(DRIVER, encoding="utf-8")
                flags = [f"-I{path}" for path in [home, *INCLUDES]]
                subprocess.run([*os.environ.get("CC", "cc").split(), "-std=c11", "-O0", *flags, "driver.c", "-o", "driver"],
                               cwd=home, check=True, capture_output=True, text=True, timeout=120)
                return subprocess.run([str(home / "driver")], capture_output=True, text=True, timeout=30)

            texts = [source] + [broken(source, old, new) for _, _, old, new in MUTANTS]
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                results = list(pool.map(verdict, enumerate(texts)))
        self.assertEqual((0, ""), (results[0].returncode, results[0].stdout), "the unchanged header")
        self.assertEqual([], [m[0] for m, r in zip(MUTANTS, results[1:]) if r.returncode != 1])


def prove(workers):
    """scripts/prove-kernel.sh answers 0 for a proof, 1 when F* refuses it and anything else when nothing was decided."""
    source = HEADER.read_text(encoding="utf-8")
    jobs = [("control", label, source) for label in (1, 2, 3)]
    jobs += [(name, label, broken(source, old, new)) for name, label, old, new in MUTANTS]
    failed = 0
    with tempfile.TemporaryDirectory(prefix="femu-diag-proofs-") as root:

        def verdict(item):
            index, (name, label, text) = item
            home = Path(root, str(index))
            home.mkdir()
            for part in ("native", "scripts", "verification"):
                shutil.copytree(ENGINE / part, home / part, symlinks=True)
            shutil.copy(ENGINE / "Makefile", home)
            # What other kernels proved is taken over; prove-kernel.sh never reuses a result of the kernel it is asked for.
            if (ENGINE / "build/pal-proof").is_dir():
                shutil.copytree(ENGINE / "build/pal-proof", home / "build/pal-proof")
            (home / HEADER.relative_to(ENGINE)).write_text(text, encoding="utf-8")
            done = subprocess.run(["sh", "scripts/prove-kernel.sh", f"femu_diag_redact_{label}"], cwd=home,
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL)
            shutil.rmtree(home)
            return name, done

        with concurrent.futures.ThreadPoolExecutor(workers) as pool:
            for name, done in pool.map(verdict, enumerate(jobs)):
                wanted = 0 if name == "control" else 1
                errors = sorted(set(re.findall(r"\* Error \d+", done.stdout)))
                print("ok  " if done.returncode == wanted else "BAD ", done.returncode, name, *errors, flush=True)
                if done.returncode != wanted:
                    failed += 1
                    print(done.stdout[-1500:], done.stderr[-500:])
    print(f"{len(MUTANTS)} broken kernels and 3 controls, {failed} wrong")
    return 1 if failed else 0


if __name__ == "__main__":
    if "--prove" in sys.argv[1:]:
        sys.exit(prove(int(os.environ.get("FEMU_MUTANT_JOBS", "4"))))
    unittest.main()
