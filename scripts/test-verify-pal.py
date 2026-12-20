#!/usr/bin/env python3
"""Exercise the real PAL launcher with a translator that exits zero even on diagnostics."""

import csv
import importlib.util
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
PAL = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index("-o") + 1])
diagnostics = os.environ["DIAGNOSTICS"]
body = os.environ["BODY"]
if os.environ.get("FIXTURE_IMPORT"):
    (out / ("Func_" + os.environ["FIXTURE_IMPORT"] + ".fsti")).write_text("")
warning = {"severity": 2, "message": "unused declaration"}
error = {"severity": 1, "message": "its contract is weakened"}
reports = {
    "Clean": {}, "Sentinel": {}, "NoSentinel": {},
    "Warning": {"a.c": [warning]},
    "Error": {"a.c": [warning], "b.h": [warning, error]},
    "InvalidEntry": {"a.c": [{"severity": True, "message": "invalid severity"}]},
}
if diagnostics != "NoSentinel":
    marker = "let _ = assert False" if diagnostics == "Sentinel" else ""
    (out / "TranslationErrors.fst").write_text("module TranslationErrors\n" + marker)
if diagnostics != "Missing":
    text = "{" if diagnostics == "Malformed" else json.dumps(reports[diagnostics])
    (out / "diagnostics.json").write_text(text)
(out / "Func_external.fst").write_text("assume (pure False)")
if body != "Missing":
    snippet = {"Verified": "true", "WrongFunction": "true", "Admit": "admit()", "Magic": "magic ()",
               "Assume": "assume (pure False)", "Dropped": "(* contract dropped: unsupported *) true"}[body]
    name = "func_other" if body == "WrongFunction" else "func_example"
    (out / "FuncImpl_example.fst").write_text("fn " + name + " () { " + snippet + " }")
'''
FSTAR = """#!/bin/sh
if [ "$1" = --version ]; then echo fixture; exit 0; fi
if [ "$1" = --locate_lib ]; then echo "$PWD/fstar-library"; exit 0; fi
case "$3" in */Utf16.fst)
  cmp "$3" proof/fstar/Utf16.fst || exit 1
  echo utf16 >> calls
  exit 0 ;;
esac
for arg in "$@"; do
  if [ "$arg" = --dep ]; then printf 'ALL_FST_FILES= \\\n\tFuncImpl_example.fst\n\nFuncImpl_example.fst.checked: FuncImpl_example.fst\n'; exit 0; fi
done
echo checked >> calls
"""


def exercise(root):
    scripts = root / "scripts"
    scripts.mkdir()
    (root / "pulse").mkdir()
    for name in ("verify-lib.sh", "check-pal-diagnostics.py"):
        if (ROOT / "scripts" / name).exists():
            shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    launcher = (ROOT / "scripts/verify-pal.sh").read_text()
    start = launcher.index("\n", launcher.index("# femu-registry-begin"))
    end = launcher.index("# femu-registry-end", start)
    (scripts / "verify-pal.sh").write_text(launcher[:start] + '\nverify_kernel example a.c example\n' + launcher[end:])
    (root / "a.c").write_text("int x;\n")
    for name, code in (("pal", PAL), ("fstar", FSTAR)):
        (root / name).write_text(code)
        (root / name).chmod(0o700)
    env = dict(os.environ, PAL_EXE=str(root / "pal"), PAL_ROOT=str(root), FSTAR_EXE=str(root / "fstar"),
               FEMU_VERIFY_JOBS="1", FEMU_VERIFY_NOCACHE="0")
    calls = root / "calls"
    cache = root / "build/pal-proof"

    def invoke(diagnostics, body):
        return subprocess.run(["sh", "scripts/verify-pal.sh"], cwd=root, text=True, capture_output=True,
                              env=dict(env, DIAGNOSTICS=diagnostics, BODY=body))

    with (ROOT / "verification/pict/pal-diagnostics.tsv").open() as cases:
        for index, row in enumerate(csv.DictReader(cases, delimiter="\t"), 1):
            diagnostics, body, state = row["Diagnostics"], row["Body"], row["Cache"]
            warm = state == "Warm"
            if not warm and cache.exists():
                shutil.rmtree(cache)
            if warm and not list(cache.glob("example@*.ok")):
                clean = invoke("Clean", "Verified")
                assert clean.returncode == 0, clean.stderr
            calls.write_text("")
            result = invoke(diagnostics, body)
            passed = diagnostics in ("Clean", "Warning") and body == "Verified"
            context = (row, result.returncode, result.stdout, result.stderr)
            assert (result.returncode == 0) == passed, context
            assert calls.read_text() == ("checked\n" if passed and not warm else ""), context
            assert ("CACHED" in result.stdout) == (passed and warm), context
            assert bool(list(cache.glob("example@*.ok"))) == (warm or passed), context
            if diagnostics == "Error":
                assert "its contract is weakened" in result.stderr and "b.h" in result.stderr, context
        print(f"PAL diagnostics: {index} cases passed")

    spec = root / "proof/fstar/Utf16.fst"
    spec.parent.mkdir(parents=True, exist_ok=True)
    spec.write_text("module Utf16\n")
    for imported in ("femu_utf8_validate", "femu_utf8_utf16_units", "femu_rtdb_validate_key", "unrelated"):
        env["FIXTURE_IMPORT"] = imported
        env["FEMU_VERIFY_NOCACHE"] = "1"
        calls.write_text("")
        result = invoke("Clean", "Verified")
        assert result.returncode == 0, result.stderr
        expected = "checked\n" if imported == "unrelated" else "utf16\nchecked\n"
        assert calls.read_text() == expected, (imported, calls.read_text(), result.stdout)


def load_diagnostics():
    spec = importlib.util.spec_from_file_location("diagnostics", ROOT / "scripts/check-pal-diagnostics.py")
    diagnostics = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(diagnostics)
    return diagnostics


def exercise_global_strides(diagnostics, table):
    """Check the exact conditional stride emitted for a constant table under --portable."""
    guard = "Pulse.Lib.C.Palow.Target.ptr_64"
    guards = {"Portable": guard, "ShortGuard": "ptr_64", "WrongWidth": guard.replace("64", "32")}
    extra = {"None": "", "Assume": "assume val boom : squash False\n", "Shadow": "let ptr_64 = true\n"}
    with (ROOT / "verification/pict/pal-global-stride.tsv").open() as cases:
        for count, row in enumerate(csv.DictReader(cases, delimiter="\t"), 1):
            form, offset, branch = row["Stride"], row["Offset"], row["Branch"]
            value = {"Typical": 24 if branch == "Wide" else 12, "LastByte": 4294967295,
                     "Limit": 4294967296, "Scaled": 2147483648}[offset]
            wide, narrow = (value, 12) if branch == "Wide" else (24, value)
            stride = str(value) if form == "Fixed" else f"(if {guards[form]} then {wide} else {narrow})"
            source = table.replace("== 4 *", f"== {stride} *") + extra[row["Extra"]]
            if offset == "Scaled":
                # The index 2 overflows a 32-bit offset although the stride itself fits.
                source = source.replace("i < 2", "i < 3").replace("s == 2", "s == 3").replace("[1; 2]", "[1; 2; 3]")
            accepted = form in ("Fixed", "Portable") and offset in ("Typical", "LastByte") and row["Extra"] == "None"
            found = diagnostics.unchecked(source, "Global_kT.fst")
            assert (found is None) == accepted, (row, found)
    print(f"PAL global strides: {count} cases passed")
    split = f"(if {guard} then 24 else 12)"
    for stride in (split[1:-1], split.replace("12", "i"), split.replace("24", "(if b then 8 else 4)"),
                   split.replace(" else 12", ""), split.replace("Lib.", "LibX"), split.replace("12", "-1")):
        bad = table.replace("== 4 *", f"== {stride} *")
        assert diagnostics.unchecked(bad, "Global_kT.fst"), bad


def exercise_array_layouts():
    """A fixed stride for a variable-size element excludes all nonempty arrays at one width."""
    diagnostics = load_diagnostics()
    target = "Pulse.Lib.C.Palow.Target.ptr_64"
    names = {"Union": "union_item", "Pointer": "ptr", "Size": "size_t"}
    with (ROOT / "verification/pict/pal-array-layout.tsv").open() as cases:
        for count, row in enumerate(csv.DictReader(cases, delimiter="\t"), 1):
            module, kind, form, fault = (row[key] for key in ("Module", "Element", "Contract", "Layout"))
            name = names.get(kind, "struct_item")
            wide, narrow = {"Pointer": (8, 4), "Size": (8, 4), "Fixed": (8, 8), "Large": (70000, 40000)}.get(kind, (24, 16))

            def number(n):
                return f"{n}sz" if n <= 65535 else f"(SizeT.uint_to_t {n})"

            def pair(a, b):
                return a if a == b else f"(if {target} then {a} else {b})"

            sizeof = pair(number(wide), number(narrow))
            stride = pair(str(wide), str(narrow))
            if fault in ("WideOnly", "NarrowOnly"):
                stride = str(wide if fault == "WideOnly" else narrow)
            if fault in ("WrongWide", "WrongNarrow"):
                stride = pair(str(wide + (fault == "WrongWide")), str(narrow + (fault == "WrongNarrow")))
            if fault == "WrongGuard":
                stride = f"(if ptr_64 then {wide} else {narrow})"
            if form == "Global":
                stride = f"(SizeT.v {sizeof})" if fault in ("Both", "WrongTag") else stride
            representation = f"{name}_repr"
            if form == "Output":
                storage = "1" if fault == "WrongStorage" else stride
                representation = f"(maybe_repr {representation} {storage})"
            alignment = "other" if fault == "WrongTag" else name
            predicate = "array_pts_to_uninit" if form == "Uninitialized" else "array_pts_to"
            clause = f"{predicate} {representation} {stride} (SizeT.v {alignment}_alignof) a 1.0R xs"
            if form == "Nullable":
                clause = f"unless_null a ({clause})"
            header = f"fn func_example (a: ptr)\n  requires {clause}\n"
            # Branch-local literals are valid in the implementation. Only the signature is shared.
            body = "\n{\n  if (" + target + ") { array_pts_to ptr_repr 8 (SizeT.v ptr_alignof) a p xs }\n}\n"
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                (directory / "TranslationErrors.fst").write_text("module TranslationErrors\n")
                (directory / "diagnostics.json").write_text("{}")
                if kind not in ("Pointer", "Size") and fault != "Missing":
                    record = directory / (name.capitalize() + ".fst")
                    record.write_text(f"(* let {name}_sizeof : SizeT.t = 0sz *)\nlet {name}_sizeof : SizeT.t = {sizeof}\n")
                impl = "Func_example.fst" if module == "Combined" else "FuncImpl_example.fst"
                if module == "Interface":
                    (directory / "Func_example.fsti").write_text(header)
                    header = "fn func_example (a: ptr)\n"
                (directory / impl).write_text("(* array_pts_to ptr_repr 8 (SizeT.v ptr_alignof) *)\n" + header + body)
                try:
                    diagnostics.check(directory, ["example"])
                except ValueError as exc:
                    assert fault != "Both" and "array layout" in str(exc), (row, str(exc))
                else:
                    assert fault == "Both", row
    print(f"PAL array layouts: {count} cases passed")


def exercise_include_names():
    """The names of hand-written modules, read from the preprocessed C as the compiler reads them (gate-fixes Neon
    review, M5): a macro, a line continuation, an empty macro or string concatenation hides nothing."""
    diagnostics = load_diagnostics()
    pal_h = Path(__file__).resolve().parent.parent / "native/runtime"
    clang = "/usr/bin/clang" if Path("/usr/bin/clang").exists() else "clang"
    cases = {
        "#define M Global_kT\n_include_pulse(M, let x = 1)": [],
        "#define P _include_pulse\nP(Global_kT, let x = 1)": ["Global_kT"],
        "_include_\\\npulse(Glo\\\nbal_kT, let x = 1)": ["Global_kT"],
        "#define EMPTY\nEMPTY _include_pulse(Struct_s, let x = 1)": ["Struct_s"],
        "_include_pulse\r\n(Func_g, let x = 1)": ["Func_g"],
        "_include_pulse(Spec, let x = 1)\n_include_pulse(GlobalSpec, let y = 2)": [],
        'int a [[clang::annotate("pal-includes", "Glo" "bal_kT", 0)]];': ["Global_kT"],
        # Second review, M1: escapes and prefixes are read as the compiler reads them.
        'int a [[clang::annotate("pal\\x2dincludes", "Global_kT", 0)]];': ["Global_kT"],
        'int a [[clang::annotate("pal\\055includes", "Struct_s", 0)]];': ["Struct_s"],
        'int a [[clang::annotate("pal-" u8"includes", u8"Func_" "g", 0)]];': ["Func_g"],
        'int a [[clang::annotate("pal-includes", "Glo\\142al_kT", 0)]];': ["Global_kT"],
        'int a [[clang::annotate("pal-includes",u8"global_kT", 0)]];': ["global_kT"],
    }
    with tempfile.TemporaryDirectory() as directory:
        for body, refused in cases.items():
            source = Path(directory) / "unit.c"
            source.write_text(f'#include "pal.h"\n{body}\n')
            text = subprocess.run([clang, "-E", "-P", "-DC2PULSE", f"-I{pal_h}", str(source)], capture_output=True,
                                  text=True, check=True).stdout
            try:
                diagnostics.check_include_names(text, "unit.c")
                found = []
            except ValueError as error:
                found = re.findall(r"generates: (\w+)", str(error))
            assert found == refused, (body, found)
    assert diagnostics.include_names('x "pal-includes", "A" "B", y') == ["AB"]
    for text in ('"pal-includes", " Global_kT"', '"pal-includes", "Global_kT.fst x"', '"pal-includes", M',
                 '"pal-includes", \'G\'', '"pal-includes", "\\q"'):
        try:
            diagnostics.include_names(text)
        except ValueError:
            continue
        raise AssertionError(text)
    print(f"PAL include names: {len(cases) + 6} cases passed")


def exercise_unchecked():
    """The constructs that let F* accept a module without proving it, and lookalikes that do not."""
    diagnostics = load_diagnostics()
    refused = ["let f () : Lemma False = admit ()", "let f () : Lemma False = admitP False", "assume val x : False",
               "let f () : Lemma False = assume False", "let f = magic ()", "let f : False = unsafe_coerce ()",
               "let f () : Lemma False = _ by (tadmit ())", "#push-options \"--admit_smt_queries true\"",
               "#set-options \"--lax\"", "#reset-options \"--z3rlimit 10 --warn_error -19\"",
               "#push-options \"--report_assumes warn\"", "(* contract dropped: unsupported *)",
               # A comment between the pragma and its options, and tactics that admit (second review).
               "#push-options // bypass\n\"--report_assumes warn\"\nlet f () : Lemma False = assert False by (admit_all ())",
               "#set-options (* c *) \"--warn_error -19\"", "let f () : Lemma False = assert False by (admit1 ())",
               "let f () : Lemma False = FStar.Tactics.V2.admit_all ()", "#set-options \"--no_smt\"",
               "#set-options \"--z3cliopt smt.timeout=1\"", "#push-options \"--unsafe_tactic_exec\"",
               "friend FStar.Ghost", "#lang-fstar", "#reset-options", "#push-options \"--z3rlimit 1;--lax\"",
               "(* never closed",
               # Third review, M3: a character literal that holds a quote must not open a string that hides the rest.
               "let _ = '\"'\nlet boom () : Lemma False = FStar.Pervasives.unsafe_coerce ()",
               "let _ = '\"'\nfriend FStar.Ghost", "let _ = '\\''\nlet f () : Lemma False = admit ()",
               "let _ = '\\\\' let s = \"\\\"\" let f () : Lemma False = admit ()",
               "let _ = ''' let f () : Lemma False = admit () (* ' *)", "let s = \"never closed",
               # A quote that starts neither a character literal nor a type variable: F* may read it otherwise.
               "let _ = '\\q' \"", "let x = ' (* *)",
               # Fourth review, 2: a number takes no prime, so `0'"'` is 0 and a character literal.
               "let _ = (fun (_:int) (_:FStar.Char.char) -> ()) 0'\"'\nlet boom () : Lemma False = admit ()\n// \""]
    accepted = ["#push-options \"--z3rlimit 80 --fuel 2\"\nlet f () : Lemma True = ()\n#pop-options",
                "let assumption_free = 1", "let relaxed = 2",
                "fn func_femu_stream_keepalive_admit () { true }", "#set-options \"--z3rlimit 40\"",
                "#push-options \"--fuel 1 --ifuel 1 --split_queries always\"", "#restart-solver",
                "(* an admit in a comment, (* nested *) too *) let x = 1", "let message = \"never admit\"",
                "fn f (#perm_s: perm) (#val_s: erased int)\n  requires emp\n  ensures emp\n{ () }",
                # Character literals, type variables and primes are neither strings nor comments.
                "let quote = '\"' let paren = '(' let star = '*' let c = '\\'' let x' = 1 let x'' = x'",
                "let id (x: 'a) : 'a = x let n = '\\n' let h = '\\x41' let u = '\\u0041' let q = '''",
                "let utf = 'é' let s = \"(* not a comment\" let t = \"it's\"",
                # A pragma's name inside a string is no pragma (third review, S1).
                "let tag = \"#set-options\" let alias = \"#utf-8\""]
    # PAL's module of a constant global: its layout axioms only, and the element axiom only beside a constant value.
    table = ("module Global_kT\nassume val addr_var_kT : ptr\n"
             "assume val addr_var_kT_not_null : squash (not (is_null addr_var_kT))\n"
             "let var_kT : (s: Seq.seq int { Seq.length s == 2 }) = (const_seq_with_len [1; 2])\n"
             "assume val elem_off_var_kT : (i: SizeT.t { SizeT.v i < 2 }) -> (o: SizeT.t { SizeT.v o == 4 * SizeT.v i })\n"
             "assume val acquire_elem_var_kT : (i: SizeT.t { SizeT.v i < 2 }) -> stt_ghost unit emp_inames emp\n"
             "  (fun _ -> exists* (p: perm). int_pts_to (addr_var_kT +! elem_off_var_kT i) p (Seq.index var_kT (SizeT.v i)))\n")
    assert diagnostics.unchecked(table, "Global_kT.fst") is None, diagnostics.unchecked(table, "Global_kT.fst")
    for bad in (table.replace("squash (not (is_null addr_var_kT))", "squash False"),
                table + "assume val boom : squash False\n",
                table.replace("let var_kT", "let other_kT"),
                table.replace("Seq.index var_kT", "Seq.index other_kT")):
        assert diagnostics.unchecked(bad, "Global_kT.fst"), bad
    assert diagnostics.unchecked(table, "Global_kU.fst") and diagnostics.unchecked(table, "Spec.fst")
    # Second review, M2: anything besides the header, the axioms and the global's value could redefine a name the
    # axioms use, so then no axiom is allowed.
    for extra in ("type ptr = False\n", "let is_null _ = true\n", "  let is_null _ = true\n", "  open X\n",
                  "let var_kT2 = 1\n", "noeq type struct_bad = | A\n"):
        assert diagnostics.unchecked(table + extra, "Global_kT.fst"), extra
        assert diagnostics.unchecked(extra + table, "Global_kT.fst"), extra
    assert diagnostics.unchecked(table.replace("(const_seq_with_len [1; 2])",
                                               "(const_seq_with_len [1; 2]) type ptr = False"), "Global_kT.fst")
    headed = table.replace("module Global_kT\n", "module Global_kT\n#lang-pulse\nopen Pulse\nmodule Seq = FStar.Seq\n"
                                                "#set-options \"--z3rlimit 40\"\nopen Struct_box\n")
    assert diagnostics.unchecked(headed, "Global_kT.fst") is None, diagnostics.unchecked(headed, "Global_kT.fst")
    # PAL's release of an element: a checked ghost function that drops the permission, in exactly PAL's shape.
    element = "int_pts_to (addr_var_kT +! elem_off_var_kT i) p (Seq.index var_kT (SizeT.v i))"
    release = ("\nghost fn release_elem_var_kT (i: SizeT.t { SizeT.v i < 2 })\n  requires exists* (p: perm). " + element +
               "\n  ensures  emp\n{\n  drop_ (exists* (p: perm). " + element + ")\n}\n")
    assert diagnostics.unchecked(table + release, "Global_kT.fst") is None, diagnostics.unchecked(table + release,
                                                                                                    "Global_kT.fst")
    for bad in (release.replace("ensures  emp", "ensures  pure False"), release + "let ptr = 1\n",
                release.replace("\n}\n", "\n}\nlet x = 1 in ()\n}\n"), release.replace("drop_ (", "drop_ (pure False ** "),
                release.replace("release_elem_var_kT", "release_elem_var_kU"),
                release.replace("(SizeT.v i))\n  ensures", "(SizeT.v 0))\n  ensures"),
                release.replace("drop_ (exists* (p: perm). int_pts_to", "drop_ (exists* (p: perm). bool_pts_to")):
        assert diagnostics.unchecked(table + bad, "Global_kT.fst"), bad
    # gate-fixes Neon review: an offset past 2^32 bytes, and a fake constant value inside a string, give nothing.
    huge = table.replace("SizeT.v o == 4 * SizeT.v i", "SizeT.v o == 18446744073709551616 * SizeT.v i")
    assert diagnostics.unchecked(huge, "Global_kT.fst"), huge
    exercise_global_strides(diagnostics, table)
    stringy = table.replace("let var_kT : (s: Seq.seq int { Seq.length s == 2 }) = (const_seq_with_len [1; 2])\n",
                            "let s = \"\nlet var_kT : t = (const_seq_with_len \"\n")
    assert diagnostics.unchecked(stringy, "Global_kT.fst"), stringy
    assert diagnostics.unchecked(table + "(* never closed", "Global_kT.fst")
    scalar = ("module Global_kS\nassume val addr_var_kS : ptr\n"
              "assume val addr_var_kS_not_null : squash (not (is_null addr_var_kS))\n"
              "assume val var_kS : struct_json\n"
              "assume val acquire_var_kS : unit -> stt_ghost unit emp_inames emp\n"
              "  (fun _ -> exists* (p: perm). struct_json_pts_to addr_var_kS p var_kS)\n")
    assert diagnostics.unchecked(scalar, "Global_kS.fst") is None, diagnostics.unchecked(scalar, "Global_kS.fst")
    for bad in (scalar.replace(": struct_json\n", ": False\n"), scalar.replace(": struct_json\n", ": empty\n"),
                scalar.replace("assume val var_kS : struct_json\n", ""),
                scalar.replace("addr_var_kS p var_kS", "addr_var_kS p other")):
        assert diagnostics.unchecked(bad, "Global_kS.fst"), bad
    # Options that only remove facts are harmless; adding facts or naming no `*` is not.
    assert diagnostics.unchecked("#push-options \"--using_facts_from '* -S.t_repr -S.u'\"") is None
    for options in ("'* +S.t'", "'S.t'", "'* -S.t' --lax", "'*'", "'* -A' -x -B''", "'* -A'x"):
        assert diagnostics.unchecked(f"#push-options \"--using_facts_from {options}\""), options
    for source in refused:
        assert diagnostics.unchecked(source), source
    for source in accepted:
        assert diagnostics.unchecked(source) is None, (source, diagnostics.unchecked(source))
    print(f"Unchecked F*: {len(refused) + len(accepted)} cases passed")


PLAN_FSTAR = """#!/bin/sh
if [ "$1" = --locate_lib ]; then echo "$FIXTURE_LIBRARY"; exit 0; fi
if [ "$1" = --version ]; then echo fixture; exit 0; fi
cat deps.txt
"""
HEADER = "open Pulse\n"
CONTRACT = "fn func_g (x: int)\n  requires emp\n  ensures pure (x > 0)\n"


def dependency_output(files, rules, silent=()):
    """What `fstar --dep full` prints: the files in F*'s order, and a rule with the direct dependencies of each (but
    the `silent` ones)."""
    text = "ALL_FST_FILES= \\\n" + "".join(f"\t{name} \\\n" for name in files) + "\n"
    rules = dict(rules, **{name: [] for name in files if name not in rules})
    for name, needs in rules.items():
        if name in silent:
            continue
        text += f"{name}.checked: \\\n\t{name}" + "".join(f" \\\n\t{need}.checked" for need in needs) + "\n\n"
    return text


def contract(function, claim="x > 0"):
    return f"fn func_{function} (x: int)\n  requires emp\n  ensures pure ({claim})\n"


def exercise_plan(root):
    """What `--plan` trusts: a callee's interface only when a registered kernel proves the same contract against the
    same generated modules, by F*'s dependency rules, and never in a cycle of kernels; any other generated module is
    checked, refused if it switches checking off, and must come from the translation or the libraries."""
    diagnostics = load_diagnostics()
    fstar = root / "fstar"
    fstar.write_text(PLAN_FSTAR)
    fstar.chmod(0o700)
    (root / "pulse").mkdir()
    (root / "pulse/Pulse.fst").write_text("module Pulse")
    os.environ["FIXTURE_LIBRARY"] = str(root / "library")
    cases = 0

    def run_plan(name, kernels, silent=()):
        """kernels: (label, source, functions, files, rules, listing or None for every file the rules name). The
        caller's rules leave out the files in `silent`."""
        nonlocal cases
        cases += 1
        scratch = root / name
        rows = []
        for label, source, functions, files, rules, listing in kernels:
            (scratch / label).mkdir(parents=True)
            for file, text in files.items():
                (scratch / label / file).write_text(text)
            if listing is None:
                listing = list(dict.fromkeys([need for needs in rules.values() for need in needs] + list(rules)))
            (scratch / label / "deps.txt").write_text(dependency_output(listing, rules, silent if label == "caller" else ()))
            rows.append(f"{label}\t{source}\t{' '.join(functions)}")
        (scratch / "kernels.tsv").write_text("\n".join(rows) + "\n")
        try:
            diagnostics.plan(scratch, str(fstar), str(root / "pulse"), scratch / "cache", 2)
        except ValueError as error:
            return str(error)
        return None

    def scenario(name, caller_files, callee_files, deps, registered=True, caller_rules=None, callee_rules=None,
                 silent=()):
        caller_rules = caller_rules or {"FuncImpl_f.fst": ["Func_g.fsti"]}
        callee_rules = callee_rules or {"Func_g.fst": []}
        kernels = [("caller", "a.c", ["f"], caller_files, caller_rules, deps)]
        if registered:
            kernels.append(("callee", "b.c", ["g"], callee_files, callee_rules, None))
        else:
            (root / name / "callee").mkdir(parents=True)
            for file, text in callee_files.items():
                (root / name / "callee" / file).write_text(text)
        return run_plan(name, kernels, silent)

    caller = {"FuncImpl_f.fst": "module FuncImpl_f\nfn func_f () { () }", "Spec.fst": "module Spec\nlet v = 1",
              "Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT}
    callee = {"Func_g.fst": "module Func_g\n" + HEADER + CONTRACT + "{\n  ()\n}", "Spec.fst": "module Spec\nlet v = 1"}
    deps = ["Spec.fst", "Func_g.fsti", "FuncImpl_f.fst"]
    assert scenario("trusted", caller, callee, deps) is None
    assert (root / "trusted/caller/.trust").read_text() == "g callee b.c\n"
    assert (root / "trusted/caller/.dependencies").read_text() == "Spec.fst\n"
    # The caller states a stronger contract than the callee proves.
    stronger = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT.replace("x > 0", "False")})
    assert "no registered kernel proves" in scenario("stronger", stronger, callee, deps)
    # Second review, M3: a block on a line of its own inside the contract is no body; only the implementation's final
    # block is cut, so what follows the inner block is compared.
    braced = "fn func_g (x: int\n{\n  x > 0\n})\n  requires emp\n  ensures pure (CLAIM)\n"
    inner = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + braced.replace("CLAIM", "False")})
    proved = dict(callee, **{"Func_g.fst": "module Func_g\n" + HEADER + braced.replace("CLAIM", "True") + "{\n  ()\n}"})
    assert "no registered kernel proves" in scenario("braced-stronger", inner, proved, deps)
    same = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + braced.replace("CLAIM", "True")})
    assert scenario("braced-same", same, proved, deps) is None
    # A string that holds a brace does not end the interface either.
    quoted = 'fn func_g (x: int)\n  requires pure (\"\n{\n\" == \"\n{\n\")\n  ensures pure (CLAIM)\n'
    inner = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + quoted.replace("CLAIM", "False")})
    proved = dict(callee, **{"Func_g.fst": "module Func_g\n" + HEADER + quoted.replace("CLAIM", "True") + "{\n  ()\n}"})
    assert "no registered kernel proves" in scenario("quoted-stronger", inner, proved, deps)
    # A proof marked divergent on the line of its declaration vouches only for a caller that is divergent too.
    looping = dict(callee, **{"Func_g.fst": "module Func_g\n" + HEADER + "divergent " + CONTRACT + "{\n  ()\n}"})
    assert "no registered kernel proves" in scenario("divergent-proof", caller, looping, deps)
    weak = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + "divergent\n" + CONTRACT})
    assert scenario("divergent-both", weak, looping, deps) is None
    # No kernel proves g any more: the caller cannot go on trusting it.
    assert "no registered kernel proves" in scenario("unregistered", caller, callee, deps, registered=False)
    # The kernel proves g in FuncImpl_g.fst, which also opens the interface of g's own callee h (proved in the same
    # kernel): still the same contract.
    def opening_kernels(open_line, interface_h=None, spec="module Spec\nlet v = 1"):
        files = {"FuncImpl_g.fst": "module FuncImpl_g\n" + HEADER + open_line + "\n" + CONTRACT + "{\n  ()\n}",
                 "FuncImpl_h.fst": "module FuncImpl_h\n" + contract("h", "True") + "{\n  ()\n}",
                 "Func_h.fsti": interface_h or "module Func_h\n" + contract("h", "True"),
                 "Spec.fst": spec}
        rules = {"FuncImpl_g.fst": ["Func_h.fsti", "Spec.fst"], "FuncImpl_h.fst": [], "Func_h.fsti": []}
        return [("caller", "a.c", ["f"], caller, {"FuncImpl_f.fst": ["Func_g.fsti"]}, deps),
                ("callee", "b.c", ["g", "h"], files, rules, None)]
    found = run_plan("opens-callee", opening_kernels("open Func_h"))
    assert found is None, found
    # Any other module opened on one side only counts, even one that declares nothing the contract names: a qualified
    # name, an operator or a transitive use can still reach it (gate-fixes Neon review, M1/M2).
    assert "no registered kernel proves" in run_plan("opens-other", opening_kernels("open Spec"))
    # A contract that names func_h itself keeps the open of Func_h: it could mean another definition.
    named_h = opening_kernels("open Func_h")
    named_h[1][3]["FuncImpl_g.fst"] = named_h[1][3]["FuncImpl_g.fst"].replace("x > 0", "x > 0 /\\ func_h == func_h")
    assert "no registered kernel proves" in run_plan("opens-named", named_h)
    # An opened Func_h that declares more than func_h could change what a name in the contract means: it counts,
    # whether the extra declaration follows the signature, precedes it, or is indented.
    for name, extra in (("after", "\nlet x = 0"), ("indented", "\n  val x : int"), ("noeq", "\nnoeq type t = | A"),
                        ("splice", "\n%splice[x] (fun () -> [])"), ("atomic", "\natomic fn x () requires emp ensures emp"),
                        ("same-line", " let x = 0")):
        loaded = "module Func_h\n" + contract("h", "True") + extra
        assert "no registered kernel proves" in run_plan(f"opens-{name}", opening_kernels("open Func_h", loaded))
    # The kernel does not prove h itself: its interface is not one the kernel vouches for.
    unproved = opening_kernels("open Func_h")
    unproved[1] = ("callee", "b.c", ["g"], unproved[1][3], unproved[1][4], None)
    assert "no registered kernel proves" in run_plan("opens-unproved", unproved)
    before = "module Func_h\nlet x = 0\n" + contract("h", "True")
    assert "no registered kernel proves" in run_plan("opens-before", opening_kernels("open Func_h", before))
    # An `_include_pulse(Func_g, ...)` module is an implementation the caller does not prove.
    injected = dict(caller, **{"Func_g.fst": "module Func_g\nlet boom () : Lemma False = admit ()"})
    assert "does not prove" in scenario("injected", injected, callee, deps + ["Func_g.fst"])
    # The contract reads a specification module whose text differs from the callee's.
    spec = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT.replace("x > 0", "x > Spec.v")})
    other = dict(callee, **{"Func_g.fst": callee["Func_g.fst"].replace("x > 0", "x > Spec.v"),
                            "Spec.fst": "module Spec\nlet v = 0"})
    uses_spec = {"FuncImpl_f.fst": ["Func_g.fsti"], "Func_g.fsti": ["Spec.fst"]}
    assert "no registered kernel proves" in scenario("spec", spec, other, deps, caller_rules=uses_spec,
                                                     callee_rules={"Func_g.fst": ["Spec.fst"]})
    # An interface of a specification module is checked too.
    fsti = dict(caller, **{"Spec.fsti": "module Spec\nassume val boom : unit -> Lemma False"})
    assert "switches checking off" in scenario("fsti", fsti, callee, ["Spec.fsti"] + deps)
    # A module from outside the translation and the libraries, and one that shadows a library module.
    assert "outside the translation" in scenario("outside", caller, callee, ["../elsewhere/Evil.fst"] + deps)
    shadow = dict(caller, **{"Pulse.fst": "module Pulse"})
    assert "named like a library module" in scenario("shadow", shadow, callee, ["Pulse.fst"] + deps)

    # Third review, M2: what the contract reads is F*'s dependency closure, not the names the interface spells out.
    # `Spec` includes `Helper` (or names it through `module H = Helper`), and the two Helpers differ.
    reads = CONTRACT.replace("x > 0", "Spec.p x")
    included = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + reads,
                               "Spec.fst": "module Spec\ninclude Helper", "Helper.fst": "module Helper\nlet p x = false"})
    helper = dict(callee, **{"Func_g.fst": "module Func_g\n" + HEADER + reads + "{\n  ()\n}",
                             "Spec.fst": "module Spec\ninclude Helper", "Helper.fst": "module Helper\nlet p x = x = x"})
    through = {"FuncImpl_f.fst": ["Func_g.fsti"], "Func_g.fsti": ["Spec.fst"], "Spec.fst": ["Helper.fst"]}
    proved_through = {"Func_g.fst": ["Spec.fst"], "Spec.fst": ["Helper.fst"]}
    assert "no registered kernel proves" in scenario("include", included, helper, deps + ["Helper.fst"],
                                                     caller_rules=through, callee_rules=proved_through)
    same = dict(helper, **{"Helper.fst": included["Helper.fst"]})
    assert scenario("include-same", included, same, deps + ["Helper.fst"], caller_rules=through,
                    callee_rules=proved_through) is None
    # Fourth review, 1: F* may spell a generated file `./Spec.fst`, on either side of a rule.
    dotted = {"FuncImpl_f.fst": ["./Func_g.fsti"], "./Func_g.fsti": ["./Spec.fst"], "./Spec.fst": ["./Helper.fst"]}
    dotted_deps = ["./Spec.fst", "./Func_g.fsti", "FuncImpl_f.fst", "./Helper.fst"]
    assert "no registered kernel proves" in scenario("include-dotted", included, helper, dotted_deps,
                                                     caller_rules=dotted, callee_rules=proved_through)
    assert scenario("include-dotted-same", included, same, dotted_deps, caller_rules=dotted,
                    callee_rules=proved_through) is None
    # A file F* loads but prints no rule for: the output was not read as F* meant it, so nothing is compared silently.
    assert "say nothing of Func_g.fsti" in scenario("silent", included, same, deps + ["Helper.fst"],
                                                    caller_rules=through, callee_rules=proved_through,
                                                    silent=("Func_g.fsti",))
    # A specification module whose name starts with Func is compared like any other.
    named = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + CONTRACT.replace("x > 0", "FunctionSpec.p x"),
                            "FunctionSpec.fst": "module FunctionSpec\nlet p x = false"})
    function_spec = dict(callee, **{"Func_g.fst": named["Func_g.fsti"] + "{\n  ()\n}",
                                    "FunctionSpec.fst": "module FunctionSpec\nlet p x = x = x"})
    assert "no registered kernel proves" in scenario(
        "function-spec", named, function_spec, deps + ["FunctionSpec.fst"],
        caller_rules={"FuncImpl_f.fst": ["Func_g.fsti"], "Func_g.fsti": ["FunctionSpec.fst"]},
        callee_rules={"Func_g.fst": ["FunctionSpec.fst"]})
    # The interfaces of specification modules count: the two Spec.fsti differ, the Spec.fst agree.
    interfaced = dict(caller, **{"Func_g.fsti": "module Func_g\n" + HEADER + reads,
                                 "Spec.fsti": "module Spec\nval p : int -> prop", "Spec.fst": "module Spec\nlet p x = True"})
    weaker_spec = dict(callee, **{"Func_g.fst": "module Func_g\n" + HEADER + reads + "{\n  ()\n}",
                                  "Spec.fsti": "module Spec\nval p : int -> Type0", "Spec.fst": interfaced["Spec.fst"]})
    assert "no registered kernel proves" in scenario(
        "spec-interface", interfaced, weaker_spec, ["Spec.fsti"] + deps,
        caller_rules={"FuncImpl_f.fst": ["Func_g.fsti"], "Func_g.fsti": ["Spec.fsti"], "Spec.fst": ["Spec.fsti"]},
        callee_rules={"Func_g.fst": ["Spec.fsti"], "Spec.fst": ["Spec.fsti"]})

    # Third review, M1: kernels that prove their functions from each other's contracts.
    def kernel(label, source, function, calls):
        """A kernel that proves `function`, whose body calls `calls`, each proved elsewhere."""
        files = {f"FuncImpl_{function}.fst": f"module FuncImpl_{function}\n" + contract(function, "False") + "{\n  ()\n}"}
        files.update({f"Func_{g}.fsti": f"module Func_{g}\n" + contract(g, "False") for g in calls})
        return label, source, [function], files, {f"FuncImpl_{function}.fst": [f"Func_{g}.fsti" for g in calls]}, None

    two = [kernel("k1", "c.c", "f", ["g"]), kernel("k2", "c.c", "g", ["f"])]
    assert "a cycle of trust" in run_plan("cycle-two", two)
    three = [kernel("k1", "a.c", "f", ["g"]), kernel("k2", "b.c", "g", ["h"]), kernel("k3", "c.c", "h", ["f"])]
    found = run_plan("cycle-three", three)
    assert "a cycle of trust" in found and all(f"{fn} ({label})" in found for fn, label in
                                               (("f", "k1"), ("g", "k2"), ("h", "k3"))), found
    # One kernel's function calls another's, whose function calls back a different one of the first: no cycle.
    both = kernel("k1", "a.c", "f", ["g"])
    both[2].append("h")
    both[3]["FuncImpl_h.fst"] = "module FuncImpl_h\n" + contract("h", "False") + "{\n  ()\n}"
    both[4]["FuncImpl_h.fst"] = []
    assert run_plan("no-cycle", [both, kernel("k2", "b.c", "g", ["h"])]) is None
    # A cycle through a function's own interface inside a kernel and a trusted callee.
    inner = kernel("k1", "a.c", "f", ["g"])
    inner[2].append("h")
    inner[3]["FuncImpl_h.fst"] = "module FuncImpl_h\n" + contract("h", "False") + "{\n  ()\n}"
    inner[3]["Func_h.fsti"] = "module Func_h\n" + contract("h", "False")
    inner[4].update({"FuncImpl_h.fst": ["Func_f.fsti"], "Func_f.fsti": []})
    inner[3]["Func_f.fsti"] = "module Func_f\n" + contract("f", "False")
    assert "a cycle of trust" in run_plan("cycle-inner", [inner, kernel("k2", "b.c", "g", ["h"])])
    print(f"PAL plan: {cases} cases passed")


def exercise_real_dependencies(root):
    """The plan reads the dependency rules of the F* that verifies the proofs: a callee's contract whose specification
    reaches, through an `include`, a module that differs from the prover's is not trusted (fourth review, 1)."""
    fstar = os.environ.get("FSTAR_EXE") or shutil.which("fstar.exe") or str(Path.home() / ".local/bin/fstar.exe")
    pulse = Path(os.environ.get("PAL_ROOT", Path.home() / ".local/share/toolchains/pal")) / "pulse"
    if not (os.access(fstar, os.X_OK) and pulse.is_dir()):
        print("PAL plan with F*: skipped, no F* or PAL Pulse library here")
        return
    diagnostics = load_diagnostics()
    interface = ("#lang-pulse\nopen Pulse\nfn func_g (x: int)\n  requires emp\n  returns r: int\n"
                 "  ensures pure (Spec.p x)\n")
    caller = {"FuncImpl_f.fst": "module FuncImpl_f\n#lang-pulse\nopen Pulse\nopen Func_g\nfn func_f (x: int)\n"
                                "  requires emp\n  ensures emp\n{\n  let _ = func_g x;\n  ()\n}\n",
              "Func_g.fsti": "module Func_g\n" + interface, "Spec.fst": "module Spec\ninclude Helper\n",
              "Helper.fst": "module Helper\nlet p (x: int) : prop = False\n"}
    callee = {"Func_g.fst": "module Func_g\n" + interface + "{\n  x\n}\n", "Spec.fst": caller["Spec.fst"],
              "Helper.fst": "module Helper\nlet p (x: int) : prop = True\n"}

    def plan(name, helper):
        scratch = root / name
        for label, files in (("caller", caller), ("callee", dict(callee, **{"Helper.fst": helper}))):
            (scratch / label).mkdir(parents=True)
            for file, text in files.items():
                (scratch / label / file).write_text(text)
        (scratch / "kernels.tsv").write_text("caller\ta.c\tf\ncallee\tb.c\tg\n")
        try:
            diagnostics.plan(scratch, fstar, str(pulse), scratch / "cache", 2)
        except ValueError as error:
            return str(error)
        return None

    refused = plan("differs", callee["Helper.fst"])
    assert refused and "no registered kernel proves this contract of g" in refused, refused
    assert plan("agrees", caller["Helper.fst"]) is None
    assert (root / "agrees/caller/.trust").read_text() == "g callee b.c\n"
    print("PAL plan with F*: 2 cases passed")


def exercise_registration(root):
    """Removing the registration of a callee reruns, and fails, a caller whose proof was cached."""
    scripts = root / "scripts"
    scripts.mkdir()
    (root / "pulse").mkdir()
    for name in ("verify-lib.sh", "check-pal-diagnostics.py"):
        shutil.copyfile(ROOT / "scripts" / name, scripts / name)
    for source in ("a.c", "b.c"):
        (root / source).write_text("int x;\n")
    (root / "pal").write_text(REGISTRATION_PAL)
    (root / "fstar").write_text(REGISTRATION_FSTAR)
    for name in ("pal", "fstar"):
        (root / name).chmod(0o700)
    launcher = (ROOT / "scripts/verify-pal.sh").read_text()
    start = launcher.index("\n", launcher.index("# femu-registry-begin"))
    end = launcher.index("# femu-registry-end", start)
    env = dict(os.environ, PAL_EXE=str(root / "pal"), PAL_ROOT=str(root), FSTAR_EXE=str(root / "fstar"),
               FEMU_VERIFY_JOBS="1", FEMU_VERIFY_NOCACHE="0")

    def run(registry):
        (scripts / "verify-pal.sh").write_text(launcher[:start] + "\n" + registry + launcher[end:])
        return subprocess.run(["sh", "scripts/verify-pal.sh"], cwd=root, text=True, capture_output=True, env=env)

    both = run("verify_kernel caller a.c f\nverify_kernel callee b.c g\n")
    assert both.returncode == 0, both.stderr
    again = run("verify_kernel caller a.c f\nverify_kernel callee b.c g\n")
    assert again.returncode == 0 and again.stdout.count("CACHED") == 2, again.stdout
    alone = run("verify_kernel caller a.c f\n")
    assert alone.returncode != 0 and "no registered kernel proves" in alone.stderr, (alone.stdout, alone.stderr)
    print("PAL registration: 3 cases passed")


REGISTRATION_PAL = r'''#!/usr/bin/env python3
import sys
from pathlib import Path
out = Path(sys.argv[sys.argv.index("-o") + 1])
contract = "fn func_g (x: int)\n  requires emp\n  ensures pure (x > 0)\n"
(out / "TranslationErrors.fst").write_text("module TranslationErrors\n")
(out / "diagnostics.json").write_text("{}")
if "f" in sys.argv:
    (out / "FuncImpl_f.fst").write_text("module FuncImpl_f\nfn func_f () { () }")
    (out / "Func_g.fsti").write_text("module Func_g\n" + contract)
    (out / "deps.txt").write_text("\tFunc_g.fsti \\\n\tFuncImpl_f.fst\n\nFunc_g.fsti.checked: Func_g.fsti\n"
                                  "FuncImpl_f.fst.checked: FuncImpl_f.fst Func_g.fsti.checked\n")
else:
    (out / "Func_g.fst").write_text("module Func_g\n" + contract + "{\n  ()\n}")
    (out / "deps.txt").write_text("\tFunc_g.fst\n\nFunc_g.fst.checked: Func_g.fst\n")
'''
REGISTRATION_FSTAR = """#!/bin/sh
if [ "$1" = --version ]; then echo fixture; exit 0; fi
if [ "$1" = --locate_lib ]; then echo "$PWD/fstar-library"; exit 0; fi
for arg in "$@"; do
  if [ "$arg" = --dep ]; then printf 'ALL_FST_FILES= \\\n'; cat deps.txt; exit 0; fi
done
"""


if __name__ == "__main__":
    exercise_unchecked()
    exercise_array_layouts()
    exercise_include_names()
    with tempfile.TemporaryDirectory() as directory:
        exercise_plan(Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        exercise_real_dependencies(Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        exercise_registration(Path(directory))
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
