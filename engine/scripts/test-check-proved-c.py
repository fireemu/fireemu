"""The function finder of check-proved-c.py on the shapes of C that this repository uses."""

from contextlib import redirect_stderr, redirect_stdout
import csv
import importlib
import io
from pathlib import Path
import sys
import subprocess
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
lint = importlib.import_module("check-proved-c")
functions = lint.functions


class Functions(unittest.TestCase):
    def test_definitions(self):
        with patch.object(lint, "TOP_LEVEL_TOKEN", wraps=lint.TOP_LEVEL_TOKEN) as tokens:
            self.assertEqual(functions("int a(void) { if (x) { b(); } }\nstatic inline T *c(int d) {}"), ["a", "c"])
        tokens.finditer.assert_not_called()

    def test_contract_between_the_head_and_the_body(self):
        self.assertEqual(functions("static bool a(_array const uint8_t *t, size_t n)\n  _requires(t._length == n)\n"
                                   "  _ensures(return ==> _forall(size_t k, k < n ==> t[k] != 0))\n{ while (n) {} }"), ["a"])

    def test_a_contract_on_what_a_pointer_holds(self):
        self.assertEqual(functions("static void a(_out int *x)\n  _ensures(*x == 1)\n{ *x = 1; }"), ["a"])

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

    def test_a_pulse_block_is_no_definition(self):
        source = """_include_pulse(Spec,
          let rec value (s: Seq.seq int) (hi: nat) : Tot int (decreases hi) = if hi = 0 then 0 else value s (hi - 1)
          let lemma () : Lemma (ensures True) = ()
        )
        _let(bool small(int x), x < 3)
        static inline int a(int x) _ensures(return == x) { return x; }"""
        self.assertEqual(functions(source), ["a"])

    def test_a_parenthesis_in_an_fstar_comment_hides_nothing(self):
        source = """_include_pulse(Spec,
          (* a stray ( parenthesis, (* nested *) here *)
          let lemma () : Lemma (ensures True) = ()
        )
        int a(int x) { return x; }"""
        self.assertEqual(functions(source), ["a"])

    def test_an_unbalanced_pulse_block_fails(self):
        for source in ("_include_pulse(Spec, let x = (1\nint a(int x) { return x; }",
                       "_let(bool small(int x), (* open *)\nint a(int x) { return x; }"):
            with self.assertRaises(SystemExit):
                functions(source)

    def test_a_function_named_like_a_pulse_form(self):
        self.assertEqual(functions("static int _type(int x) { return x; }\nint b(void) { return _type(1); }"),
                         ["_type", "b"])
        self.assertEqual(functions("static int\n_let(int x)\n{ return x; }"), ["_let"])
        self.assertEqual(functions("int a(void) {\n  _let(1, 2);\n  return 0;\n}\nint b(void) { return 1; }"),
                         ["a", "b"])

    def test_a_pulse_block_after_a_declaration(self):
        source = """#ifndef A_H
        #define A_H
        #include "pal.h"
        int a(void);
          _include_pulse (Spec, let x = 1)
        _let(bool small(int x), x < 3)
        int b(void) { return 1; }
        #endif"""
        self.assertEqual(functions(source), ["b"])

    def test_a_pulse_module_named_like_a_generated_one_fails(self):
        # The PAL checker trusts the shape of PAL's Global_ and Struct_ modules; a hand-written one must not pose as one.
        for name in ("Global_kT", "Struct_s", "Func_f", "FuncImpl_f", "TranslationErrors"):
            with self.assertRaises(SystemExit):
                functions(f"_include_pulse({name}, let x = 1)\nint b(void) {{ return 1; }}")
        self.assertEqual(functions("_include_pulse(GlobalSpec, let x = 1)\nint b(void) { return 1; }"), ["b"])

    def test_a_pulse_block_inside_a_conditional_fails(self):
        # The include guard is no conditional, but any other one could hide what the block is (third review, M4).
        for source in ("#ifdef C2PULSE\n_let(bool small(int x), x < 3)\n#endif\nint b(void) { return 1; }",
                       "#ifndef A_H\n#define A_H\n#if X\n_type(t, int)\n#endif\n#endif\n",
                       "#ifndef A_H\n#define A_H\n#endif\n#if X\n_type(t, int)\n#endif\n",
                       "#ifndef A_H\n#define B_H\n_type(t, int)\n#endif\n"):
            with self.assertRaises(SystemExit):
                functions(source)

    def test_a_pulse_block_after_a_conditional_with_two_branches(self):
        # Fourth review, 3: dropping the inactive branch must leave #else and #endif on lines of their own.
        source = "#ifdef FOO\nint a(void) { return 1; }\n#else\nint b(void) { return 2; }\n#endif\n" \
                 "_include_pulse(Spec, let x = 1)\n"
        self.assertEqual(functions(source), ["a", "b"])

    def test_a_conditional_brace_does_not_hide_a_pulse_block(self):
        # Third review, M4: both branches open a brace, so the unexpanded text never returns to the top level.
        source = """#ifdef FOO
void a(void) {
#else
void b(void) {
#endif
  return;
}
#if 0
_let(
#endif
static int hidden(int x) { return x; }
#if 0
)
#endif"""
        try:
            self.assertIn("hidden", functions(source))
        except SystemExit:
            pass

    def test_a_pulse_block_that_a_conditional_opens_fails(self):
        source = "#if 0\n_let(\n#endif\nstatic int hidden(int x) { return x; }\n#if 0\n)\n#endif"
        with self.assertRaises(SystemExit):
            functions(source)

    def test_a_dereference_in_a_c_pulse_block_is_no_comment(self):
        source = ("_let(int deref(int *p), (*p))\nstatic int hidden(int x) { return x; }\n"
                  "static void after(void *q) { use((int*)q); }")
        self.assertEqual(functions(source), ["hidden", "after"])

    def test_a_conditional_between_the_type_and_a_pulse_named_function(self):
        source = "static int\n#ifdef FOO\n_type(int x) { return x; }\n#else\nother(int x) { return x; }\n#endif"
        self.assertEqual(functions(source), ["_type", "other"])

    def test_returning_a_function_pointer(self):
        self.assertEqual(functions("int (*a(int x))(int) { return f(x); }\nint b(int (*f)(int)) {}"), ["a", "b"])

    def test_braces_opened_in_both_branches_of_a_conditional(self):
        source = """void a(void) {
        #ifdef _WIN32
          if (x) {
        #else
          if (y) {
        #endif
          }
        }
        void b(void) {}"""
        self.assertEqual(functions(source), ["a", "b"])

    def test_a_function_in_each_branch(self):
        self.assertEqual(functions("#if X\nint a(void) {}\n#elif Y\nint n(void) {}\n#else\nint b(void) {}\n#endif\nint c(void) {}"),
                         ["a", "c", "n", "b"])

    def test_a_function_in_another_branch_than_the_conditional_around_it(self):
        source = """#if A
        #if B
        int a(void) {}
        #else
        int b(void) {}
        #endif
        #elif C
        int c(void) {}
        #else
        #ifdef D
        int d(void) {}
        #endif
        #endif"""
        self.assertEqual(sorted(functions(source)), ["a", "b", "c", "d"])

    def test_repeated_views_keep_each_body_in_order(self):
        source = "#if A\n#if B\nint a(void) {\n#define X 1\n return 1; }\n#else\nint a(void) { return 2; }\n#endif\n#endif"
        self.assertEqual(lint.branch(source, 0), source.replace("\nint a(void) { return 2; }", ""))
        spans = {}
        with patch.object(lint, "definitions", wraps=lint.definitions) as parse, \
                patch.object(lint, "conditionals", wraps=lint.conditionals) as split:
            self.assertEqual(functions(source, spans=spans), ["a"])
        self.assertEqual(spans, {"a": ["{\n\n return 1; }", "{ return 2; }"] * 2})
        self.assertEqual(parse.call_count, 2)
        self.assertEqual(split.call_count, 1)

    def test_braces_that_do_not_match_stop_the_check(self):
        with self.assertRaises(SystemExit):
            functions("void a(void) { {\n}\nvoid b(void) {}")




def write_harness(root, text):
    (root / "verification/cbmc/h.c").write_text(text)
    (root / "scripts").mkdir(exist_ok=True)
    (root / "scripts/verify-cbmc.sh").write_text("printf 'verification/cbmc/h.c\\tproof_h\\t-DENABLED\\targs\\n'\n")


class Undelegated(unittest.TestCase):
    """An excused function that branches like code that decides must call a proved function or be called by a CBMC
    harness."""

    def run_on(self, source, harness=""):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "native").mkdir()
            (Path(root) / "verification/cbmc").mkdir(parents=True)
            (Path(root) / "native/a.c").write_text(source)
            write_harness(Path(root), harness)
            saved, lint.ROOT = lint.ROOT, Path(root)
            try:
                return lint.undelegated({("native/a.c", "glue")}, {("native/k.h", "kernel")})
            finally:
                lint.ROOT = saved

    deciding = ("int glue(int x) { if (x) return 1; for (;;) {} while (x) {} switch (x) {} return x ? 1 : 2; }\n")

    def test_deciding_without_a_proved_call_is_refused(self):
        self.assertEqual(self.run_on(self.deciding), {("native/a.c", "glue"): 5})

    def test_a_proved_call_or_a_harness_lets_it_through(self):
        self.assertEqual(self.run_on(self.deciding.replace("return x ? 1 : 2;", "return kernel(x) ? 1 : 2;")), {})
        self.assertEqual(self.run_on(self.deciding, "void proof_h(void) { glue(1); }"), {})
        self.assertEqual(self.run_on(self.deciding, "void helper(void) { glue(1); } void proof_h(void) { helper(); }"), {})
        self.assertEqual(self.run_on(self.deciding, "void proof_other(void) { glue(1); } void proof_h(void) {}"),
                         {("native/a.c", "glue"): 5})
        disabled = "void proof_h(void) {\n#ifndef ENABLED\n glue(1);\n#endif\n}"
        self.assertEqual(self.run_on(self.deciding, disabled), {("native/a.c", "glue"): 5})
        self.assertEqual(self.run_on(self.deciding, disabled.replace("ifndef", "ifdef")), {})
        self.assertEqual(self.run_on(self.deciding, "/* glue(1); */ void proof_h(void) {}"), {("native/a.c", "glue"): 5})

    allocating = "int glue(int x) { void *p = malloc(x); if (!p) return 1; while (x) {} return x ? 1 : 0; }"

    def test_glue_with_few_branches_passes(self):
        self.assertEqual(self.run_on(self.allocating), {})

    def test_a_body_seen_in_several_views_counts_once(self):
        glue = "int glue(int x) { if (x) {} if (x) {} return x ? 1 : 0; }\n"
        self.assertEqual(self.run_on("#if A\nint a(void) { return 1; }\n#else\nint a(void) { return 2; }\n#endif\n" + glue),
                         {})
        deciding = "#if A\nint glue(int x) { return x; }\n#else\n" + self.deciding + "#endif\n"
        self.assertEqual(self.run_on(deciding), {("native/a.c", "glue"): 5})

    def test_branches_in_another_function_do_not_count(self):
        self.assertEqual(self.run_on("int other(int x) { if (x) {} if (x) {} if (x) {} if (x) {} return 0; }\n"
                                     "int glue(int x) { return other(x); }"), {})


class BranchBudget(unittest.TestCase):
    """An excused function with many branches has a budget that only shrinks, and no other one may become that large."""

    @staticmethod
    def source(branches):
        # A switch with one case is two branches; the call keeps the glue rule (GLUE_BRANCHES) out of the way.
        return ("int glue(int x) { void *p = malloc(x); kernel(x); switch (x) { case 1: break; }"
                + " if (x) {}" * (branches - 2) + " }\n")

    def gate(self, branches, budget, before=None, reason="alloc: grows a buffer", arguments=(), source=None):
        """The whole check on one excused function: its exit code, its messages and the budget file afterwards."""
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for folder in ("native", "scripts", "verification/cbmc"):
                (root / folder).mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / "native/a.c").write_text(self.source(branches) if source is None else source)
            (root / lint.REGISTRY).write_text("")
            (root / lint.LEGACY).write_text("")
            (root / lint.WEAK).write_text("")
            (root / lint.BRANCHING).write_text("")
            write_harness(root, "void proof_h(void) { glue(1); }")
            (root / lint.EXCEPTIONS).write_text(f"native/a.c\tglue\t{reason}\n")
            if budget is not None:
                (root / lint.BRANCH_BUDGET).write_text("# note\n" + budget)
            base = {lint.BRANCH_BUDGET: before and lint.read_legacy(before)}
            errors, code = io.StringIO(), 0
            with patch.object(lint, "ROOT", root), patch.object(sys, "argv", ["check-proved-c", *arguments]), \
                    patch.object(lint, "legacy_before", side_effect=lambda listing=None: base.get(listing)), \
                    redirect_stderr(errors), redirect_stdout(io.StringIO()):
                try:
                    lint.main()
                except SystemExit as failure:
                    code = failure.code
            file = root / lint.BRANCH_BUDGET
            return code, errors.getvalue(), file.read_text() if file.is_file() else None

    row = staticmethod(lambda count: f"native/a.c\tglue\t{count}\n")

    def test_a_function_at_its_budget_passes(self):
        self.assertEqual(self.gate(45, self.row(45), self.row(45))[:2], (0, ""))
        self.assertEqual(self.gate(45, self.row(45), self.row(50))[:2], (0, ""))

    def test_one_more_branch_fails(self):
        code, errors, _ = self.gate(46, self.row(45), self.row(45))
        self.assertEqual(code, 1)
        self.assertIn("grew from 45 to 46 branches", errors)

    def test_one_more_case_fails(self):
        grown = self.source(45).replace("case 1:", "case 1: case 2:")
        self.assertIn("grew from 45 to 46 branches", self.gate(0, self.row(45), self.row(45), source=grown)[1])

    def test_raising_or_adding_a_budget_fails(self):
        for before in (self.row(45), "native/b.c\tother\t99\n"):
            code, errors, _ = self.gate(46, self.row(46), before)
            self.assertEqual(code, 1)
            self.assertIn("which only shrinks: native/a.c: glue", errors)

    def test_a_new_large_exception_fails_at_the_limit(self):
        for budget in (None, ""):
            self.assertEqual(self.gate(39, budget)[:2], (0, ""))
            code, errors, _ = self.gate(40, budget)
            self.assertEqual(code, 1)
            self.assertIn("excused with 40 branches", errors)

    def test_a_smaller_function_lowers_its_budget(self):
        code, errors, _ = self.gate(44, self.row(45), self.row(45))
        self.assertEqual(code, 1)
        self.assertIn("run with --prune", errors)
        self.assertEqual(self.gate(44, self.row(45), self.row(45), arguments=["--prune"]), (0, "", "# note\n" + self.row(44)))
        self.assertIn("left " + lint.BRANCH_BUDGET, self.gate(39, self.row(45), self.row(45))[1])
        self.assertEqual(self.gate(39, self.row(45), self.row(45), arguments=["--prune"]), (0, "", "# note\n"))

    def test_prune_never_raises_a_budget(self):
        code, errors, budget = self.gate(46, self.row(45), self.row(45), arguments=["--prune"])
        self.assertEqual((code, budget), (1, "# note\n" + self.row(45)))
        self.assertIn("grew from 45 to 46 branches", errors)

    def test_the_largest_body_counts(self):
        source = "#if A\n" + self.source(41) + "#else\n" + self.source(46) + "#endif\n"
        self.assertIn("grew from 45 to 46 branches", self.gate(0, self.row(45), self.row(45), source=source)[1])

    def test_a_malformed_or_repeated_budget_fails(self):
        for budget in ("native/a.c\tglue\n", self.row("many"), self.row(39), self.row(45) + self.row(46)):
            with self.subTest(budget=budget):
                self.assertIn(lint.BRANCH_BUDGET, str(self.gate(45, budget)[0]))


class ExceptionChecks(unittest.TestCase):
    """Both checks must see every view of the right file on each invocation."""

    def test_one_parse_per_file_and_run(self):
        import tempfile
        table = lint.ROOT / "verification/pict/proved-c-lint.tsv"
        with tempfile.TemporaryDirectory() as directory, table.open() as rows:
            root = Path(directory)
            for folder in ("native", "scripts", "verification/cbmc"):
                (root / folder).mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            (root / lint.REGISTRY).write_text("")
            (root / lint.LEGACY).write_text("native/b.c\tother\n")
            previous = {("native/b.c", "other")}
            (root / "native/b.c").write_text(Undelegated.allocating + "\n" + Undelegated.deciding.replace("glue", "other"))
            cases = csv.reader(rows, delimiter="\t")
            self.assertEqual(next(cases), ["View", "Prefix", "Body"])
            for view, prefix, body in cases:
                with self.subTest(view=view, prefix=prefix, body=body):
                    source = Undelegated.allocating if body == "Allocating" else Undelegated.deciding
                    if view != "Single":
                        source = "#if A\nint glue(int x) { return x; }\n#else\n" + source + "\n#endif\n"
                    if view == "Nested":
                        source = "#if B\n" + source + "#endif\n"
                    if prefix == "Block":
                        source = "_include_pulse (Spec, let x = 1)\n" + source
                    if prefix == "Function":
                        source = "static int _type(int x) { return x; }\n" + source
                    (root / "native/a.c").write_text(source)
                    harness = "void proof_h(void) { glue(1); }" if body == "Harnessed" else ""
                    write_harness(root, harness)
                    names = "glue _type" if prefix == "Function" else "glue"
                    (root / lint.EXCEPTIONS).write_text(f"native/a.c\t{names}\talloc: grows a buffer\n"
                                                        "native/b.c\tglue\talloc: grows a buffer\n")
                    errors = io.StringIO()
                    with patch.object(lint, "ROOT", root), patch.object(
                            lint, "legacy_before",
                            side_effect=lambda listing=None: None if listing == lint.BRANCH_BUDGET else previous), \
                            patch.object(sys, "argv", ["check-proved-c"]), patch.object(lint, "functions", wraps=functions) as parse, \
                            redirect_stderr(errors), redirect_stdout(io.StringIO()):
                        if body == "Allocating":
                            lint.main()
                        else:
                            with self.assertRaises(SystemExit) as failure:
                                lint.main()
                            self.assertEqual(failure.exception.code, 1)
                    self.assertEqual("branches more than" in errors.getvalue(), body == "Deciding")
                    self.assertEqual("shows no alloc" in errors.getvalue(), body != "Allocating")
                    self.assertTrue(all(line.endswith(": native/a.c: glue") for line in errors.getvalue().splitlines()))
                    self.assertEqual(parse.call_count, 3)  # Two native sources and the registered harness.


class Weak(unittest.TestCase):
    """A registered kernel counts as proved only if its contract tells the caller something."""

    def run_on(self, source, header=""):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "native").mkdir()
            (Path(root) / "native/a.c").write_text(source)
            (Path(root) / "native/a.h").write_text(header)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            saved, lint.ROOT = lint.ROOT, Path(root)
            try:
                return set(lint.weak({("native/a.c", "k")}))
            finally:
                lint.ROOT = saved

    def test_memory_safety_only_or_trivial_is_weak(self):
        for contract in ("_requires(a._length == n)", "_requires(a._length == n) _ensures(true)",
                         "_ensures((1))", "_ensures(n == n)", "_ensures(return <= UINT32_MAX)",
                         "_ensures(return < 16U) _ensures(return >= 0)", "_requires(false) _ensures(return == n)",
                         "/* _ensures(return == n) */"):
            with self.subTest(contract=contract):
                self.assertEqual(self.run_on(f"uint32_t k(_array const uint8_t *a, size_t n) {contract} {{ return 0; }}"),
                                 {("native/a.c", "k")})

    def test_a_contract_about_the_result_is_not_weak(self):
        for contract in ("_ensures(return == (n > 0U))", "_ensures(return <= n)",
                         "_ensures(return < 16U) _ensures(*out == n)"):
            with self.subTest(contract=contract):
                self.assertEqual(self.run_on(f"uint32_t k(_array const uint8_t *a, size_t n) {contract} {{ return 0; }}"),
                                 set())

    def test_a_contract_on_the_header_declaration_counts(self):
        source = '#include "a.h"\nuint32_t k(size_t n) { return n; }'
        self.assertEqual(self.run_on(source, "uint32_t k(size_t n) _ensures(return == n);"), set())
        self.assertEqual(self.run_on(source, "uint32_t k(size_t n) _ensures(true);"), {("native/a.c", "k")})
        self.assertEqual(self.run_on(source.replace('#include "a.h"', ""), "uint32_t k(size_t n) _ensures(return == n);"),
                         {("native/a.c", "k")})

    def test_header_list_is_shared_only_within_one_check(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(subprocess, "check_output", wraps=subprocess.check_output) as git:
            root = Path(directory)
            (root / "native").mkdir()
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            contracts = {("native/a.c", "k"), ("native/b.c", "k")}
            for path, _ in contracts:
                (root / path).write_text('#include "a.h"\nuint32_t k(size_t n) { return n; }')
            with patch.object(lint, "ROOT", root):
                (root / "native/a.h").write_text("uint32_t k(size_t n) _ensures(return == n);")
                self.assertEqual(set(lint.weak(contracts)), set())
                self.assertEqual(git.call_count, 1)
                (root / "native/a.h").rename(root / "native/b.h")
                self.assertEqual(set(lint.weak(contracts)), contracts)
                self.assertEqual(git.call_count, 2)
                self.assertEqual(lint.defined(), contracts)
                self.assertEqual(lint.included("native/a.c"), set())

    def test_the_declaration_that_carries_the_contract_counts(self):
        self.assertEqual(self.run_on("uint32_t k(size_t n) _ensures(return == n);\nuint32_t k(size_t n) { return n; }"),
                         set())


class Detached(unittest.TestCase):
    """A contract clause after a `;` is dropped by PAL without a word."""

    def run_on(self, source):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "native").mkdir()
            (Path(root) / "native/a.h").write_text(source)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            saved, lint.ROOT = lint.ROOT, Path(root)
            try:
                return list(lint.detached())
            finally:
                lint.ROOT = saved

    def test_a_clause_after_a_semicolon_is_found(self):
        self.assertEqual(self.run_on("int k(int n)\n  _requires(n > 0);\n  /* the order */\n  _ensures(return == n);\n"),
                         [("native/a.h", 4, "_ensures")])
        self.assertEqual(self.run_on("int k(int n);\n#define A 1\n_requires(n > 0);"), [("native/a.h", 3, "_requires")])
        self.assertEqual(self.run_on("int k(int n) { _ensures(n > 0) return n; }"), [("native/a.h", 1, "_ensures")])
        self.assertEqual(self.run_on("void k(int n) { while (n) { n--; _invariant(n > 0) } }"),
                         [("native/a.h", 1, "_invariant")])

    def test_attached_clauses_pass(self):
        self.assertEqual(self.run_on(
            "#define POSITIVE(n) _requires((n) > 0)\nint k(int n) POSITIVE(n) _ensures(return == 0)\n{\n"
            "  for (int i = 0; i < n; i++) _invariant(i <= n) _decreases(n - i) { }\n"
            "  while (n > 0) /* ; */ _invariant(n >= 0) { n--; }\n  return 0;\n}\nint j(void)\n  _ensures(return == 1);\n"),
                         [])


class Category(unittest.TestCase):
    """An excuse's category must show in the excused function's code."""

    def run_on(self, source, reason, path="native/a.c"):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "native").mkdir()
            (Path(root) / path).write_text(source)
            saved, lint.ROOT = lint.ROOT, Path(root)
            try:
                return lint.miscategorized({(path, "f"): reason})
            finally:
                lint.ROOT = saved

    def test_alloc_must_allocate(self):
        deciding = "int f(int x) { if (x > 3) return 1; return 0; }"
        self.assertEqual(self.run_on(deciding, "alloc: grows a buffer")[0], {("native/a.c", "f"): "alloc"})
        self.assertEqual(self.run_on("int f(int x) { char *p = malloc(x); if (!p) return 1; free(p); return 0; }",
                                     "alloc: grows a buffer")[0], {})
        self.assertEqual(self.run_on("int f(int x) { if (x > 0) return femu_arena_alloc_aligned(x); return 0; }",
                                     "alloc: allocates from arena")[0], {})
        for api in sorted(lint.ALLOC_APIS):
            with self.subTest(api=api):
                self.assertEqual(self.run_on(f"int f(int x) {{ if (x > 0) return {api}(x); return 0; }}",
                                             "alloc: calls known allocating API")[0], {})

    def test_syscall_fnptr_variadic(self):
        self.assertEqual(self.run_on("int f(int fd) { if (fd < 0) return -1; return close(fd); }", "syscall: closes")[0],
                         {})
        self.assertEqual(self.run_on("int f(int x) { return x ? 1 : 0; }", "syscall: closes")[0],
                         {("native/a.c", "f"): "syscall"})
        self.assertEqual(self.run_on("int f(const void *a, const void *b) { return a < b ? -1 : 1; }", "fnptr: qsort")[0],
                         {})
        self.assertEqual(self.run_on("int f(int a) { return a ? -1 : 1; }\nvoid g(void) { sort(f); }", "fnptr: callback")[0],
                         {})
        self.assertEqual(self.run_on("int f(int a) { return a ? -1 : 1; }", "fnptr: callback")[0],
                         {("native/a.c", "f"): "fnptr"})
        self.assertEqual(self.run_on("int f(int n, ...) { va_list ap; va_start(ap, n); if (n) {} va_end(ap); return 0; }",
                                     "variadic: formats")[0], {})

    def test_wrappers_and_calls_through_pointers_count(self):
        both = lambda source, reason: self.run_on(source, reason)[0]
        self.assertEqual(both("char *f(int n) { if (n) {} return femu_arena_alloc_aligned(n, 8); }", "alloc: copies"), {})
        self.assertEqual(both("int f(const m_t *m, int x) { if (x) {} return m->handler(x); }", "fnptr: dispatch"), {})
        self.assertEqual(both("int f(key_of_t key_of, int x) { if (x) {} return key_of(x); }", "fnptr: key"), {})
        self.assertEqual(both("int f(int x) { if (x) {} return g(x); }", "fnptr: dispatch"), {("native/a.c", "f"): "fnptr"})

    def test_only_signature_checks_read_the_declarations_again(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "native").mkdir()
            subprocess.run(["git", "init", "-q"], cwd=lint.ROOT, check=True)
            callback = b"int/**/f(key_of_t key_of, int x) { if (x) {} return key_of(x); }\n"
            (lint.ROOT / "native/a.c").write_bytes(callback + callback.replace(b"*/f", b"*/g") + b"/*\xff*/")
            callbacks = {("native/a.c", name): "fnptr: callback" for name in ("f", "g")}
            bodies = {}
            self.assertEqual(lint.defined(bodies), set(callbacks))
            self.assertEqual(lint.miscategorized(callbacks), ({}, set()))
            with patch.object(Path, "read_text", autospec=True, side_effect=Path.read_text) as read:
                self.assertEqual(lint.miscategorized(callbacks, bodies), ({}, set()))
                self.assertEqual(read.call_count, 1)
                wrong = lint.miscategorized({key: "alloc: buffer" for key in callbacks}, bodies)
                self.assertEqual(wrong, ({key: "alloc" for key in callbacks}, set()))
                self.assertEqual(read.call_count, 1)

    def test_a_diff_driver_is_a_test_hook(self):
        deciding = "int f(int x) { if (x) return 1; return 0; }"
        self.assertEqual(self.run_on(deciding, "test-hook: oracle driver")[0], {("native/a.c", "f"): "test-hook"})
        self.assertEqual(self.run_on(deciding, "test-hook: oracle driver", "native/a_diff.c")[0], {})

    def test_branch_free_glue_passes_and_pal_bug_is_not_checked(self):
        self.assertEqual(self.run_on("int f(int x) { return g(x); }", "alloc: forwards")[0], {})
        self.assertEqual(self.run_on("int f(int x) { if (x) return 1; return 0; }", "pal-bug: Error 19 at ...")[0], {})

    def test_missing_category_is_reported(self):
        self.assertEqual(self.run_on("int f(int x) { return x; }", "Opens sockets and more words here")[1],
                         {("native/a.c", "f")})


class StrictLint(unittest.TestCase):
    """Strict checks preventing silent PAL/proof regressions caught in practice."""

    def test_prohibited_mem_calls_in_proved_kernels(self):
        bodies = {"native/a.h": {"k": ["{ memcpy(dst, src, n); }"], "ok": ["{ dst[0] = src[0]; }"]}}
        contracts = {("native/a.h", "k"), ("native/a.h", "ok")}
        self.assertEqual(list(lint.prohibited_mem_calls(contracts, bodies)), [("native/a.h", "k", "memcpy")])

    def test_trailing_conjunction_in_include_pulse(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "native").mkdir()
            subprocess.run(["git", "init", "-q"], cwd=lint.ROOT, check=True)
            (lint.ROOT / "native/a.h").write_text(
                "_include_pulse(M,\n  let p (x: int) = x >= 0 /\\\n    x < 10\n)\n"
                "_include_pulse(Ok,\n  let q (x: int) = x >= 0\n    /\\ x < 10\n)\n")
            self.assertEqual(list(lint.trailing_conjunctions()), [("native/a.h", 2)])

    def test_duplicate_exception_entry_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "verification").mkdir()
            (lint.ROOT / lint.EXCEPTIONS).write_text(
                "native/a.c\tf\talloc: first reason with enough words\n"
                "native/a.c\tf\talloc: second reason with enough words\n")
            with self.assertRaises(SystemExit) as failure:
                lint.read_exceptions()
            self.assertIn("duplicate exception entry", str(failure.exception))

    def test_duplicate_pal_label_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "scripts").mkdir()
            (lint.ROOT / lint.REGISTRY).write_text(
                'verify_kernel "dup_lbl" "native/a.h" f\n'
                'verify_kernel "dup_lbl" "native/b.h" g\n')
            with self.assertRaises(SystemExit) as failure:
                lint.proved({("native/a.h", "f"), ("native/b.h", "g")})
            self.assertIn("duplicate PAL label", str(failure.exception))


class C2PulseBody(unittest.TestCase):
    """A registered kernel body must not branch on C2PULSE."""

    def run_on(self, source, contracts):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "native").mkdir()
            (lint.ROOT / "native/a.h").write_text(source)
            return lint.c2pulse_in_kernel_bodies(contracts)

    def test_c2pulse_inside_registered_kernel_body_is_detected(self):
        for directive in ("#ifndef C2PULSE", "#ifdef C2PULSE", "#if !defined(C2PULSE)"):
            with self.subTest(directive=directive):
                source = f"int k(int x) {{\n{directive}\n  x++;\n#endif\n  return x;\n}}\n"
                hits = self.run_on(source, {("native/a.h", "k")})
                self.assertEqual(hits, {("native/a.h", "k"): [2]})

    def test_c2pulse_outside_body_or_macro_passes(self):
        source = (
            "#ifndef C2PULSE\n#define BARRIER(x) __asm__ volatile(\"\" : \"+r\"(x))\n"
            "#else\n#define BARRIER(x) ((void)0)\n#endif\n"
            "int k(int x) {\n  BARRIER(x);\n  return x;\n}\n"
        )
        self.assertEqual(self.run_on(source, {("native/a.h", "k")}), {})

    def test_c2pulse_comment_only_passes(self):
        source = "int k(int x) {\n#if 1\n  return x;\n#endif /* !C2PULSE */\n}\n"
        self.assertEqual(self.run_on(source, {("native/a.h", "k")}), {})

    def test_c2pulse_unregistered_function_is_ignored(self):
        source = "int helper(int x) {\n#ifndef C2PULSE\n  x++;\n#endif\n  return x;\n}\n"
        self.assertEqual(self.run_on(source, {("native/a.h", "other")}), {})


class RegistryGate(unittest.TestCase):
    """verify-pal.sh registrations must be unconditional and header resolution must follow include paths."""

    def test_verify_kernel_inside_if_false_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "scripts").mkdir()
            (lint.ROOT / lint.REGISTRY).write_text(
                "# femu-registry-begin\nif false; then\nverify_kernel \"k\" \"native/a.h\" f\nfi\n# femu-registry-end\n")
            with self.assertRaises(SystemExit) as failure:
                lint.registry_entries()
            self.assertIn("conditional or loop", str(failure.exception))

    def test_verify_kernel_inside_case_or_loop_fails(self):
        import tempfile
        for body in (
            "for x in a; do\nverify_kernel \"k\" \"native/a.h\" f\ndone\n",
            "case \"$x\" in\n  a) verify_kernel \"k\" \"native/a.h\" f ;;\nesac\n",
        ):
            with self.subTest(body=body):
                with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
                    (lint.ROOT / "scripts").mkdir()
                    (lint.ROOT / lint.REGISTRY).write_text(f"# femu-registry-begin\n{body}# femu-registry-end\n")
                    with self.assertRaises(SystemExit):
                        lint.registry_entries()

    def test_verify_kernel_guarded_same_line_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "scripts").mkdir()
            (lint.ROOT / lint.REGISTRY).write_text(
                "# femu-registry-begin\nfalse && verify_kernel \"k\" \"native/a.h\" f\n# femu-registry-end\n")
            with self.assertRaises(SystemExit):
                lint.registry_entries()

    def test_verify_kernel_outside_registry_markers_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "scripts").mkdir()
            (lint.ROOT / lint.REGISTRY).write_text(
                "# femu-registry-begin\n# femu-registry-end\nverify_kernel \"k\" \"native/a.h\" f\n")
            with self.assertRaises(SystemExit) as failure:
                lint.registry_entries()
            self.assertIn("outside femu-registry-begin/end", str(failure.exception))

    def test_kernels_tsv_mismatch_fails_and_match_passes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            (lint.ROOT / "scripts").mkdir()
            (lint.ROOT / lint.REGISTRY).write_text(
                "# femu-registry-begin\nverify_kernel \"lbl\" \"native/a.h\" f g\n# femu-registry-end\n")
            tsv = lint.ROOT / "kernels.tsv"
            tsv.write_text("lbl\tnative/a.h\tf g\n")
            self.assertEqual(lint.registry_entries(kernels_tsv=tsv), [("lbl", "native/a.h", ["f", "g"])])
            tsv.write_text("lbl\tnative/a.h\tf\n")
            with self.assertRaises(SystemExit) as failure:
                lint.registry_entries(kernels_tsv=tsv)
            self.assertIn("does not match", str(failure.exception))

    def test_included_resolves_include_path_and_rejects_ambiguity(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", Path(directory)):
            for d in ("native/a", "native/b", "native/c", "scripts"):
                (lint.ROOT / d).mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=lint.ROOT, check=True)
            (lint.ROOT / "native/a/common.h").write_text("int from_a(void);\n")
            (lint.ROOT / "native/b/common.h").write_text("int from_b(void);\n")
            (lint.ROOT / "native/a/use.c").write_text('#include "common.h"\n')
            # Same-directory relative include resolves uniquely to native/a/common.h.
            self.assertEqual(lint.included("native/a/use.c", include_dirs=["native/b"]), {"native/a/common.h"})
            # Two -I directories containing the same header name is ambiguous and fails.
            (lint.ROOT / "native/c/use.c").write_text('#include "common.h"\n')
            with self.assertRaises(SystemExit) as failure:
                lint.included("native/c/use.c", include_dirs=["native/a", "native/b"])
            self.assertIn("ambiguous header include", str(failure.exception))
            # Unqualified include not found in -I dirs with duplicate repo basenames fails.
            with self.assertRaises(SystemExit) as failure:
                lint.included("native/c/use.c", include_dirs=[])
            self.assertIn("ambiguous header include", str(failure.exception))


class MacroAndPreprocessed(unittest.TestCase):
    """Macro overrides of pal.h names and macro-defined functions must not hide C definitions."""

    def _setup_repo(self, directory):
        root = Path(directory)
        (root / "native/runtime").mkdir(parents=True)
        (root / "native/runtime/pal.h").write_text("#define _let(sig, body)\n#define _requires(p)\n")
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        return root

    def test_pal_macro_undef_and_redefine_fail(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", self._setup_repo(directory)):
            (lint.ROOT / "native/a.c").write_text(
                "/* #undef _let */\n#undef _let\n#define _let(name, val) int name(void) { return val; }\n")
            hits = list(lint.pal_macro_overrides())
            self.assertEqual([(h[1], h[2], h[3]) for h in hits], [(2, "undef", "_let"), (3, "define", "_let")])
            (lint.ROOT / "native/a.c").write_text("/* #define _let(a, b) */ int ok(void) { return 0; }\n")
            self.assertEqual(list(lint.pal_macro_overrides()), [])

    def test_macro_defined_function_detected_and_compound_literal_passes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", self._setup_repo(directory)):
            (lint.ROOT / "native/a.c").write_text(
                "#define DEF(n) int n(void) { return 0; }\n"
                "# define SPACED(n) int n(void) { return 0; }\n"
                "#define PASTE(n) static inline int fn_##n(int x) { return x; }\n"
                "#define LIT(x) ((struct s){(x)})\n"
                "#define BRANCH(x) if (x) { return 1; }\n"
            )
            hits = list(lint.macro_defined_functions())
            self.assertEqual([(h[2], h[3]) for h in hits], [("DEF", "n"), ("SPACED", "n"), ("PASTE", "fn_##n")])
            (lint.ROOT / "native/a.c").write_text("# define ONLY_SPACED(n) int n(void) { return 0; }\n")
            hits_spaced = list(lint.macro_defined_functions())
            self.assertEqual([(h[2], h[3]) for h in hits_spaced], [("ONLY_SPACED", "n")])

    def test_c2pulse_multiline_directive_detected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", self._setup_repo(directory)):
            (lint.ROOT / "native/m.c").write_text(
                "int helper(int c) { return c == '{'; }\n"
                "int f(int x) {\n"
                "#if 1 \\\n"
                "    && !defined(C2PULSE)\n"
                "  return x + 1;\n"
                "#else\n"
                "  return x;\n"
                "#endif\n"
                "}\n"
            )
            hits = lint.c2pulse_in_kernel_bodies({("native/m.c", "f")})
            self.assertEqual(hits, {("native/m.c", "f"): [3]})
            (lint.ROOT / "native/m.c").write_text(
                "#ifdef C2PULSE\n"
                "int split_fn(int x) { return x; }\n"
                "#else\n"
                "int split_fn(int x) { return x + 1; }\n"
                "#endif\n"
                "int scalar_fn(int x) {\n"
                "#ifndef FEMU_SCALAR_SCANS\n"
                "  return x + 1;\n"
                "#endif\n"
                "  return x;\n"
                "}\n"
            )
            hits2 = lint.c2pulse_in_kernel_bodies({("native/m.c", "split_fn"), ("native/m.c", "scalar_fn")})
            self.assertIn(("native/m.c", "split_fn"), hits2)
            self.assertNotIn(("native/m.c", "scalar_fn"), hits2)
            scalar_hits = lint.scalar_scans_in_kernel_bodies({("native/m.c", "split_fn"), ("native/m.c", "scalar_fn")})
            self.assertIn(("native/m.c", "scalar_fn"), scalar_hits)
            self.assertNotIn(("native/m.c", "split_fn"), scalar_hits)
            (lint.ROOT / "native/m.c").write_text(
                "int f(void) {\n#if defined(FEMU_SIMD_BACKEND_NEON) || defined(FEMU_SIMD_BACKEND_SSE2)\n"
                "return 1;\n#endif\nreturn 0;\n}\n"
            )
            self.assertEqual(lint.simd_split_in_kernel_bodies({("native/m.c", "f")}), {("native/m.c", "f"): [2]})
            self.assertEqual(lint.c2pulse_in_kernel_bodies({("native/m.c", "f")}), {})
            (lint.ROOT / "native/m.c").write_text(
                "#ifndef OTHER\n"
                "int elif_split(int x) { return x; }\n"
                "#elif !defined(C2PULSE)\n"
                "#define elif_split(x) ((x) + 1)\n"
                "#endif\n"
            )
            hits3 = lint.c2pulse_in_kernel_bodies({("native/m.c", "elif_split")})
            self.assertIn(("native/m.c", "elif_split"), hits3)

    def test_verify_pal_quoted_braces_do_not_corrupt_depth(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", self._setup_repo(directory)):
            (lint.ROOT / "scripts").mkdir(parents=True)
            (lint.ROOT / "scripts/verify-pal.sh").write_text(
                "verify_kernel() {\n"
                "  printf '{not a block'\n"
                "}\n"
                "# femu-registry-begin\n"
                'verify_kernel "ok_label" "native/a.c" f\n'
                "# femu-registry-end\n"
            )
            entries = lint.registry_entries()
            self.assertEqual(entries, [("ok_label", "native/a.c", ["f"])])

    def test_check_preprocessed_catches_macro_generated_function(self):
        import shutil
        import tempfile
        if shutil.which("clang") is None:
            self.skipTest("clang not available")
        with tempfile.TemporaryDirectory() as directory, patch.object(lint, "ROOT", self._setup_repo(directory)):
            (lint.ROOT / "native/bad.c").write_text(
                "#define DEF(n) int n(void) { return 1; }\n"
                "DEF(hidden)\n"
                "int visible(void) { return 0; }\n"
            )
            only_pp, _ = lint.check_preprocessed("native/bad.c", ["visible"], include_dirs=[])
            self.assertEqual(only_pp, ["hidden"])
            (lint.ROOT / "native/good.c").write_text("int visible(void) { return 0; }\n")
            self.assertEqual(lint.check_preprocessed("native/good.c", ["visible"], include_dirs=[]), ([], []))
            (lint.ROOT / "native/helper.h").write_text("static inline int from_header(void) { return 42; }\n")
            (lint.ROOT / "native/with_hdr.c").write_text(
                '#include "helper.h"\n'
                '#pragma pack(push, 1)\n'
                'struct s { int x; };\n'
                "int own_fn(int c) { return c == '{' ? from_header() : 0; }\n"
            )
            self.assertEqual(lint.check_preprocessed("native/with_hdr.c", ["own_fn"], include_dirs=["native"]), ([], []))


if __name__ == "__main__":
    unittest.main()
