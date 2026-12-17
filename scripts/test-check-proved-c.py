"""The function finder of check-proved-c.py on the shapes of C that this repository uses."""

import importlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
functions = importlib.import_module("check-proved-c").functions


class Functions(unittest.TestCase):
    def test_definitions(self):
        self.assertEqual(functions("int a(void) { if (x) { b(); } }\nstatic inline T *c(int d) {}"), ["a", "c"])

    def test_contract_between_the_head_and_the_body(self):
        self.assertEqual(functions("static bool a(_array const uint8_t *t, size_t n)\n  _requires(t._length == n)\n"
                                   "  _ensures(return ==> _forall(size_t k, k < n ==> t[k] != 0))\n{ while (n) {} }"), ["a"])

    def test_an_attribute_is_no_name(self):
        self.assertEqual(functions("__attribute__((noinline)) static int a(void) {}"), ["a"])

    def test_what_is_no_definition(self):
        source = """int a(void); struct s { int (*f)(int); }; typedef int (*g)(void);
        static const struct { int x; } rows[] = {{1}}; static int table[N(3)] = {1}; enum { A, B };
        #define M(x) static int m_##x(void) { \\
          return 1; }
        /* int b(void) {} */ // int c(void) {}
        const char *t = "int d(void) {";"""
        self.assertEqual(functions(source), [])

    def test_returning_a_function_pointer_is_named_by_the_first_parenthesis(self):
        self.assertEqual(functions("int a(int (*f)(int)) {}"), ["a"])


if __name__ == "__main__":
    unittest.main()
