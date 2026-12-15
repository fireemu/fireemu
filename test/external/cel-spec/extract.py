"""Extract the allowlisted scalar examples from the pinned SimpleTestFile fixtures."""

import ast
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
# Each group names an exact section and the tests whose CEL and Rules semantics overlap.
CASES = {
    "basic/self_eval_zeroish": "self_eval_int_zero self_eval_string_empty self_eval_string_empty_quotes self_eval_bool_false self_eval_null",
    "basic/self_eval_nonzeroish": "self_eval_int_nonzero self_eval_string_excl self_eval_bool_true",
    "logic/conditional": "true_case false_case",
    "logic/AND": "all_true all_false false_left false_right",
    "logic/OR": "all_true all_false false_left false_right",
    "logic/NOT": "not_true not_false",
    "comparisons/eq_literal": "eq_int not_eq_int eq_string not_eq_string not_eq_string_case eq_string_unicode not_eq_string_unicode_ascii eq_null eq_bool not_eq_bool eq_list_empty eq_list_numbers not_eq_list_order",
    "comparisons/ne_literal": "ne_int not_ne_int ne_string not_ne_string ne_bool not_ne_bool not_ne_null ne_list_empty not_ne_list_empty",
    "comparisons/lt_literal": "lt_int not_lt_int lt_string not_lt_string_same",
    "comparisons/gt_literal": "gt_int not_gt_int gt_string_case not_gt_string_empty_to_empty",
    "comparisons/lte_literal": "lte_int_lt lte_int_eq not_lte_int_gt lte_string_empty lte_string_lexicographical",
    "comparisons/gte_literal": "gte_int_gt gte_int_eq not_gte_int_lt gte_string_empty not_gte_string_lexicographical",
    "integer_math/int64_math": "add_positive_positive add_positive_negative add_negative_negative sub_positive_positive sub_positive_negative sub_negative_negative multiply_positive_positive multiply_positive_negative multiply_negative_negative divide_positive_positive divide_positive_negative divide_negative_negative mod_positive_positive mod_positive_negative mod_negative_negative mod_negative_positive unary_minus_pos unary_minus_neg negative_zero double_negative multiply_zero add_left_identity add_right_identity add_commutative add_associative mul_left_identity mul_right_identity mul_commutative mul_associative add_mul_distribute",
    "lists/index": "zero_based singleton middle last",
    "lists/in": "empty first middle missing",
}


def extract():
    # The selected records all use single-line string literals and a scalar value.
    # Fail closed if the source changes these forms or a selected name disappears.
    for group, cases in CASES.items():
        file, section = group.split("/")
        data = (ROOT / (file + ".textproto")).read_text(encoding="utf-8")
        block, = [s for s in data.split("\nsection {\n") if s.startswith(f'  name: "{section}"\n')]
        tests = block.split("\n  test {\n")
        for case in cases.split():
            record, = [t.split("\n  }", 1)[0] for t in tests if t.startswith(f'    name: "{case}"\n')]
            expr, = re.findall(r"^    expr: (.+)$", record, re.M)
            kind, value = single_value(record)
            expected = None if kind == "null" and value == "NULL_VALUE" else json.loads(value)
            yield dict(name=f"{group}/{case}", expr=ast.literal_eval(expr), expected=expected)


def single_value(record):
    result, = re.findall(r"^    value: \{ (int64|bool|string|null)_value: (.*?) ?\}$", record, re.M)
    return result


if __name__ == "__main__":
    print(json.dumps(list(extract()), indent=2, ensure_ascii=False))
