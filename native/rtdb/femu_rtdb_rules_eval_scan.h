#ifndef FEMU_RTDB_RULES_EVAL_SCAN_H
#define FEMU_RTDB_RULES_EVAL_SCAN_H
/* Pure decisions of the rules evaluator (femu_rtdb_rules_eval.c): decoding the text of a value, which code points
 * Java and the reference case otherwise, and which methods take which arguments. Each is proved with C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_unit_scan.h"
#include "femu_rtdb_rules_string_case.h"
#include "pal.h"

/* The next code point of UTF-8 (or WTF-8: a surrogate as three bytes) `s` at `*at`. */
/* A continuation byte's six bits. */
#define EVAL_LOW6(b) ((b) % 64)

static inline uint32_t femu_rtdb_eval_utf8_next(_array const uint8_t *s, size_t len, size_t *at)
  _requires(s._length == len && *at < len)
  _ensures(_old(s[*at]) < 128 ==> (*at == _old(*at) + 1 && return == _old(s[*at])))
  _ensures((_old(s[*at]) >= 128 && _old(s[*at]) < 224 && _old(*at) + 1 < len) ==>
           (*at == _old(*at) + 2 && return == (_old(s[*at]) % 32) * 64 + EVAL_LOW6(s[_old(*at) + 1])))
  _ensures((_old(s[*at]) >= 224 && _old(s[*at]) < 240 && _old(*at) + 2 < len) ==>
           (*at == _old(*at) + 3 &&
            return == (_old(s[*at]) % 16) * 4096 + EVAL_LOW6(s[_old(*at) + 1]) * 64 + EVAL_LOW6(s[_old(*at) + 2])))
  _ensures((_old(s[*at]) >= 128 && !(_old(s[*at]) < 224 && _old(*at) + 1 < len) &&
            !(_old(s[*at]) < 240 && _old(*at) + 2 < len) && _old(*at) + 3 < len) ==>
           (*at == _old(*at) + 4 &&
            return == (_old(s[*at]) % 8) * 262144 + EVAL_LOW6(s[_old(*at) + 1]) * 4096 + EVAL_LOW6(s[_old(*at) + 2]) * 64 +
                      EVAL_LOW6(s[_old(*at) + 3])))
  _ensures((_old(s[*at]) >= 128 && !(_old(s[*at]) < 224 && _old(*at) + 1 < len) &&
            !(_old(s[*at]) < 240 && _old(*at) + 2 < len) && !(_old(*at) + 3 < len)) ==>
           (*at == len && return == 65533))
{
  size_t i = *at;
  uint8_t b = s[i];
  if (b < 0x80U) {
    *at = i + 1U;
    return b;
  }
  if (b < 0xE0U && len - i > 1U) {
    uint32_t c = (uint32_t)(b % 32U) * 64U + (uint32_t)(s[i + 1U] % 64U);
    *at = i + 2U;
    return c;
  }
  if (b < 0xF0U && len - i > 2U) {
    uint32_t c = (uint32_t)(b % 16U) * 4096U + (uint32_t)(s[i + 1U] % 64U) * 64U + (uint32_t)(s[i + 2U] % 64U);
    *at = i + 3U;
    return c;
  }
  if (len - i > 3U) {
    uint32_t c = (uint32_t)(b % 8U) * 262144U + (uint32_t)(s[i + 1U] % 64U) * 4096U + (uint32_t)(s[i + 2U] % 64U) * 64U +
                 (uint32_t)(s[i + 3U] % 64U);
    *at = i + 4U;
    return c;
  }
  *at = len;
  return 0xFFFDU;
}

/* Code points whose case Java 21 maps otherwise than the reference's newer tables (eval.rs:588 `CASE_DIFFERS`): a
 * case change of a string holding one is an error. */
#define EVAL_IN(c, lo, hi) ((c) >= (lo) && (c) <= (hi))

static inline bool femu_rtdb_eval_case_differs(uint32_t c)
  _ensures(return == (c == 411 || c == 612 || c == 631 || c == 636 || EVAL_IN(c, 7305, 7306) || EVAL_IN(c, 42955, 42959) ||
                      EVAL_IN(c, 42962, 42965) || EVAL_IN(c, 42970, 42973) || c == 42978 || EVAL_IN(c, 43851, 43852) ||
                      EVAL_IN(c, 43884, 43885) || EVAL_IN(c, 68944, 68965) || EVAL_IN(c, 68976, 68997) ||
                      EVAL_IN(c, 93856, 93880) || EVAL_IN(c, 93883, 93907) || EVAL_IN(c, 122688, 122689) ||
                      EVAL_IN(c, 122696, 122699) || EVAL_IN(c, 122701, 122702) || EVAL_IN(c, 122705, 122706) ||
                      EVAL_IN(c, 122728, 122735) || EVAL_IN(c, 122738, 122751) || c == 122773))
{
  return c == 0x019BU || c == 0x0264U || c == 0x0277U || c == 0x027CU || EVAL_IN(c, 0x1C89U, 0x1C8AU) ||
         EVAL_IN(c, 0xA7CBU, 0xA7CFU) || EVAL_IN(c, 0xA7D2U, 0xA7D5U) || EVAL_IN(c, 0xA7DAU, 0xA7DDU) || c == 0xA7E2U ||
         EVAL_IN(c, 0xAB4BU, 0xAB4CU) || EVAL_IN(c, 0xAB6CU, 0xAB6DU) || EVAL_IN(c, 0x10D50U, 0x10D65U) ||
         EVAL_IN(c, 0x10D70U, 0x10D85U) || EVAL_IN(c, 0x16EA0U, 0x16EB8U) || EVAL_IN(c, 0x16EBBU, 0x16ED3U) ||
         EVAL_IN(c, 0x1DF40U, 0x1DF41U) || EVAL_IN(c, 0x1DF48U, 0x1DF4BU) || EVAL_IN(c, 0x1DF4DU, 0x1DF4EU) ||
         EVAL_IN(c, 0x1DF51U, 0x1DF52U) || EVAL_IN(c, 0x1DF68U, 0x1DF6FU) || EVAL_IN(c, 0x1DF72U, 0x1DF7FU) ||
         c == 0x1DF95U;
}

static inline bool femu_rtdb_eval_is_string_method(femu_rtdb_rules_method_t m)
  _ensures(return == (m == FEMU_RTDB_RULES_M_CONTAINS || m == FEMU_RTDB_RULES_M_BEGINS_WITH || m == FEMU_RTDB_RULES_M_ENDS_WITH ||
                      m == FEMU_RTDB_RULES_M_REPLACE || m == FEMU_RTDB_RULES_M_TO_LOWER_CASE ||
                      m == FEMU_RTDB_RULES_M_TO_UPPER_CASE || m == FEMU_RTDB_RULES_M_MATCHES))
{
  return m == FEMU_RTDB_RULES_M_CONTAINS || m == FEMU_RTDB_RULES_M_BEGINS_WITH || m == FEMU_RTDB_RULES_M_ENDS_WITH ||
         m == FEMU_RTDB_RULES_M_REPLACE || m == FEMU_RTDB_RULES_M_TO_LOWER_CASE ||
         m == FEMU_RTDB_RULES_M_TO_UPPER_CASE || m == FEMU_RTDB_RULES_M_MATCHES;
}

static inline bool femu_rtdb_eval_is_snapshot_method(femu_rtdb_rules_method_t m)
  _ensures(return == (m == FEMU_RTDB_RULES_M_VAL || m == FEMU_RTDB_RULES_M_CHILD || m == FEMU_RTDB_RULES_M_PARENT ||
                      m == FEMU_RTDB_RULES_M_HAS_CHILD || m == FEMU_RTDB_RULES_M_HAS_CHILDREN || m == FEMU_RTDB_RULES_M_EXISTS ||
                      m == FEMU_RTDB_RULES_M_GET_PRIORITY || m == FEMU_RTDB_RULES_M_IS_NUMBER ||
                      m == FEMU_RTDB_RULES_M_IS_STRING || m == FEMU_RTDB_RULES_M_IS_BOOLEAN))
{
  return m == FEMU_RTDB_RULES_M_VAL || m == FEMU_RTDB_RULES_M_CHILD || m == FEMU_RTDB_RULES_M_PARENT ||
         m == FEMU_RTDB_RULES_M_HAS_CHILD || m == FEMU_RTDB_RULES_M_HAS_CHILDREN || m == FEMU_RTDB_RULES_M_EXISTS ||
         m == FEMU_RTDB_RULES_M_GET_PRIORITY || m == FEMU_RTDB_RULES_M_IS_NUMBER || m == FEMU_RTDB_RULES_M_IS_STRING ||
         m == FEMU_RTDB_RULES_M_IS_BOOLEAN;
}

/* Whether a method called through a value takes `n` arguments (eval.rs `takes_arguments`). */
static inline bool femu_rtdb_eval_takes_arguments(femu_rtdb_rules_method_t m, size_t n)
  _ensures(m == FEMU_RTDB_RULES_M_REPLACE ==> return == (n == 2))
  _ensures(m == FEMU_RTDB_RULES_M_HAS_CHILDREN ==> return == (n <= 1))
  _ensures((m == FEMU_RTDB_RULES_M_VAL || m == FEMU_RTDB_RULES_M_PARENT || m == FEMU_RTDB_RULES_M_EXISTS ||
            m == FEMU_RTDB_RULES_M_GET_PRIORITY || m == FEMU_RTDB_RULES_M_IS_NUMBER || m == FEMU_RTDB_RULES_M_IS_STRING ||
            m == FEMU_RTDB_RULES_M_IS_BOOLEAN || m == FEMU_RTDB_RULES_M_TO_LOWER_CASE ||
            m == FEMU_RTDB_RULES_M_TO_UPPER_CASE) ==> return == (n == 0))
  _ensures(!(m == FEMU_RTDB_RULES_M_REPLACE || m == FEMU_RTDB_RULES_M_HAS_CHILDREN || m == FEMU_RTDB_RULES_M_VAL ||
             m == FEMU_RTDB_RULES_M_PARENT || m == FEMU_RTDB_RULES_M_EXISTS || m == FEMU_RTDB_RULES_M_GET_PRIORITY ||
             m == FEMU_RTDB_RULES_M_IS_NUMBER || m == FEMU_RTDB_RULES_M_IS_STRING || m == FEMU_RTDB_RULES_M_IS_BOOLEAN ||
             m == FEMU_RTDB_RULES_M_TO_LOWER_CASE || m == FEMU_RTDB_RULES_M_TO_UPPER_CASE) ==> return == (n == 1))
{
  if (m == FEMU_RTDB_RULES_M_REPLACE) return n == 2U;
  if (m == FEMU_RTDB_RULES_M_HAS_CHILDREN) return n <= 1U;
  if (m == FEMU_RTDB_RULES_M_VAL || m == FEMU_RTDB_RULES_M_PARENT || m == FEMU_RTDB_RULES_M_EXISTS ||
      m == FEMU_RTDB_RULES_M_GET_PRIORITY || m == FEMU_RTDB_RULES_M_IS_NUMBER || m == FEMU_RTDB_RULES_M_IS_STRING ||
      m == FEMU_RTDB_RULES_M_IS_BOOLEAN || m == FEMU_RTDB_RULES_M_TO_LOWER_CASE || m == FEMU_RTDB_RULES_M_TO_UPPER_CASE) {
    return n == 0U;
  }
  return n == 1U;
}

/* The index of the entry for `c` in the table sorted by strictly increasing `cp`, `count` when there is none. */
static inline size_t femu_rtdb_eval_case_index(_array const femu_rtdb_rules_case_entry_t *table, size_t count, uint32_t c)
  _requires(table._length == count)
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> table[i].cp < table[j].cp)))
  _ensures(return <= count)
  _ensures(return < count ==> table[return].cp == c)
  _ensures(return == count ==> _forall(size_t i, i < count ==> table[i].cp != c))
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && table._length == count)
    _invariant(_forall(size_t i, i < lo ==> table[i].cp < c))
    _invariant(_forall(size_t i, (hi <= i && i < count) ==> c < table[i].cp))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (table[mid].cp < c) {
      _assert(_forall(size_t i, i <= mid ==> table[i].cp < c));
      lo = mid + 1U;
    } else if (table[mid].cp > c) {
      _assert(_forall(size_t i, (mid <= i && i < count) ==> c < table[i].cp));
      hi = mid;
    } else {
      return mid;
    }
  }
  return count;
}

/* `Character.digit(c, 10)` over sorted, disjoint ranges of digits (`bounds[2i]..bounds[2i+1]`, each a run of tens):
 * the digit, -1 when `c` is in none. */
static inline int femu_rtdb_eval_decimal_digit(_array const uint32_t *bounds, size_t count, uint32_t c)
  _requires(bounds._length == 2 * count && count < 1000)
  _requires(_forall(size_t i, i < count ==> bounds[2 * i] <= bounds[2 * i + 1]))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> bounds[2 * i + 1] < bounds[2 * j])))
  _ensures(return == -1 || (return >= 0 && return <= 9))
  _ensures(return == -1 ==> _forall(size_t i, i < count ==> (c < bounds[2 * i] || bounds[2 * i + 1] < c)))
  _ensures(return >= 0 ==> _exists(size_t i, i < count && bounds[2 * i] <= c && c <= bounds[2 * i + 1] && return == (c - bounds[2 * i]) % 10))
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && bounds._length == 2 * count && count < 1000)
    _invariant(_forall(size_t i, i < lo ==> bounds[2 * i + 1] < c))
    _invariant(_forall(size_t i, (hi <= i && i < count) ==> c < bounds[2 * i]))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (bounds[2U * mid + 1U] < c) {
      _assert(_forall(size_t i, i <= mid ==> bounds[2 * i + 1] < c));
      lo = mid + 1U;
    } else if (bounds[2U * mid] > c) {
      _assert(_forall(size_t i, (mid <= i && i < count) ==> c < bounds[2 * i]));
      hi = mid;
    } else {
      return (int)((c - bounds[2U * mid]) % 10U);
    }
  }
  return -1;
}

#endif
