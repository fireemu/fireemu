#ifndef FEMU_RTDB_RULES_CASE_SCAN_H
#define FEMU_RTDB_RULES_CASE_SCAN_H
/* The case change of the rules' `toLowerCase` and `toUpperCase` (femu_rtdb_rules_eval.c), one code point at a time,
 * proved with C-with-PAL over the tables passed in (the evaluator passes its generated kFemuRtdbRulesJavaAlphabetic,
 * kFemuRtdbRulesStringLower and kFemuRtdbRulesStringUpper). */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules_eval_scan.h"
#include "pal.h"

/* Ranges `p[k].a..p[k].b` that are ordered and apart. */
#define CASE_RANGES_OK(p, n)                                                                                          \
  (p._length == n && _forall(size_t k, k < n ==> p[k].a <= p[k].b) &&                                                \
   _forall(size_t k, _forall(size_t m, (k < m && m < n) ==> p[k].b < p[m].a)))
/* A case table sorted by strictly increasing code point. */
#define CASE_TABLE_OK(t, n) (t._length == n && _forall(size_t k, _forall(size_t m, (k < m && m < n) ==> t[k].cp < t[m].cp)))
/* Whether the case table `t` has an entry for `c`. */
#define CASE_HAS(t, n, c) _exists(size_t k, k < n && t[k].cp == c)
/* Basic Latin letters, Latin-1 Supplement to Latin Extended-B, Greek and Coptic, Cyrillic. */
#define CASE_BLOCK(c) ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 192 && c <= 591) || (c >= 880 && c <= 1279))

/* A Latin, Greek or Cyrillic letter that changes case (eval.rs `plain_sigma_neighbour`, the letter half): in one of
 * those blocks, alphabetic, and in the lower or the upper case table. */
static inline bool femu_rtdb_rules_plain_letter(_array const femu_rtdb_rules_unit_pair_t *alphabetic, size_t alphabetic_count,
                                                _array const femu_rtdb_rules_case_entry_t *lower, size_t lower_count,
                                                _array const femu_rtdb_rules_case_entry_t *upper, size_t upper_count,
                                                uint32_t c)
  _requires(CASE_RANGES_OK(alphabetic, alphabetic_count))
  _requires(CASE_TABLE_OK(lower, lower_count) && CASE_TABLE_OK(upper, upper_count))
  _ensures(return == (CASE_BLOCK(c) &&
                      _exists(size_t k, k < alphabetic_count && alphabetic[k].a <= c && c <= alphabetic[k].b) &&
                      (CASE_HAS(lower, lower_count, c) || CASE_HAS(upper, upper_count, c))))
{
  bool block = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= 0x00C0U && c <= 0x024FU) ||
               (c >= 0x0370U && c <= 0x04FFU);
  if (!block) return false;
  if (!femu_rtdb_unit_pair_find(alphabetic, alphabetic_count, c)) return false;
  if (femu_rtdb_eval_case_index(lower, lower_count, c) < lower_count) return true;
  return femu_rtdb_eval_case_index(upper, upper_count, c) < upper_count;
}

/* Whether the capital sigma at `i` of the `n` code points `cps` is final: after a letter (no space) and before the end
 * or a space (its neighbours were checked to be plain before). */
#define CASE_SIGMA_FINAL(cps, n, i) ((i > 0 && cps[i - 1] != 32) && (i + 1 == n || cps[i + 1] == 32))

/* What the code point at `i` of the `n` code points `cps` becomes, by the case table `table` (`lower`: the lower case
 * table, with the final sigma rule): `out[0..answer)` holds the 1 to 3 code points, the answer is their count, and the
 * rest of `out` is untouched. A code point the table lacks stays itself. */
static inline size_t femu_rtdb_rules_case_map(_array const uint32_t *cps, size_t n, size_t i, bool lower,
                                              _array const femu_rtdb_rules_case_entry_t *table, size_t count,
                                              _array uint32_t *out)
  _requires(cps._length == n && i < n && out._length == 3)
  _requires(CASE_TABLE_OK(table, count))
  _requires(_forall(size_t k, k < count ==> (table[k].count >= 1 && table[k].count <= 3)))
  _ensures(out._length == 3)
  _ensures(return >= 1 && return <= 3)
  _ensures(_forall(size_t k, (return <= k && k < 3) ==> out[k] == _old(out[k])))
  _ensures((lower && cps[i] == 931) ==> (return == 1 && out[0] == (CASE_SIGMA_FINAL(cps, n, i) ? 962 : 963)))
  _ensures((!(lower && cps[i] == 931) && !CASE_HAS(table, count, cps[i])) ==> (return == 1 && out[0] == cps[i]))
  _ensures(!(lower && cps[i] == 931) ==>
           _forall(size_t e, (e < count && table[e].cp == cps[i]) ==>
                                 (return == table[e].count && _forall(size_t k, k < return ==> out[k] == table[e].to[k]))))
{
  uint32_t c = cps[i];
  if (lower && c == 0x03A3U) {
    /* The neighbours are plain (checked before): final after a letter and before the end or a space. */
    bool after_letter = i > 0U && cps[i - 1U] != ' ';
    bool before_end = i + 1U == n || cps[i + 1U] == ' ';
    out[0] = after_letter && before_end ? 0x03C2U : 0x03C3U;
    return 1U;
  }
  size_t at = femu_rtdb_eval_case_index(table, count, c);
  if (at == count) {
    out[0] = c;
    return 1U;
  }
  /* The table's code points are strictly increasing, so `at` is the one entry for `c`. */
  _assert(_forall(size_t e, (e < count && table[e].cp == c) ==> e == at));
  size_t m = table[at].count;
  for (size_t k = 0U; k < m; k++)
    _invariant(k <= m && m == table[at].count && at < count && out._length == 3 && table._length == count && m <= 3)
    _invariant(_forall(size_t j, j < k ==> out[j] == table[at].to[j]))
    _invariant(c == cps[i] && table[at].cp == c && !(lower && c == 931))
    _invariant(_forall(size_t e, (e < count && table[e].cp == c) ==> e == at))
    _invariant(_forall(size_t j, (k <= j && j < 3) ==> out[j] == _old(out[j])))
    _decreases(m - k)
  {
    out[k] = table[at].to[k];
  }
  return m;
}

#endif
