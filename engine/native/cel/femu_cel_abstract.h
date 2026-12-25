#ifndef FEMU_CEL_ABSTRACT_H
#define FEMU_CEL_ABSTRACT_H
/* Decisions on the values of a query proof, which stand for every document the query can return: what a range or an
 * exclusion proves of all its members, proved with C-with-PAL (scripts/verify-pal.sh). Value kinds follow
 * femu_cel_val_kind_t; comparison operators follow the bytecode: 2 ==, 3 !=, 4 <, 5 <=, 6 >, 7 >=. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Whether a value of this kind stands for more than one value: a partial map (14), an undetermined value (17), a
 * partial list (19), a bounded value (20), a partial map with excluded values (21), the query's data (22). */
static inline bool femu_cel_abstract_kind(uint32_t kind)
  _ensures(return == (kind == 14 || kind == 17 || (19 <= kind && kind <= 22)))
{
  return kind == 14U || kind == 17U || (kind >= 19U && kind <= 22U);
}

/* What a bound is, from its text: 0 `!=`, 1 `>`, 2 `>=`, 3 `<`, 4 `<=`. */
static inline uint32_t femu_cel_bound_form(uint8_t first, size_t len)
  _ensures(return == (first == 62 ? (len == 1 ? 1 : 2) : first == 60 ? (len == 1 ? 3 : 4) : 0))
{
  if (first == 62U) return len == 1U ? 1U : 2U;
  if (first == 60U) return len == 1U ? 3U : 4U;
  return 0U;
}

/* Where a constant stands against every member of a bound, from `cmp`, the sign of constant - bound: 1 below them all,
 * 2 above them all, 3 at or below them all, 4 at or above them all, 0 unknown. */
static inline uint32_t femu_cel_bound_side(uint32_t form, int32_t cmp)
  _requires(cmp >= -1 && cmp <= 1)
  _ensures(return == (form == 1 && cmp <= 0 ? 1 : form == 2 && cmp < 0 ? 1 : form == 2 && cmp == 0 ? 3 :
                      form == 3 && cmp >= 0 ? 2 : form == 4 && cmp > 0 ? 2 : form == 4 && cmp == 0 ? 4 : 0))
  /* Soundness over the integers: `m` is any member of the bound at 0 and `cmp` the constant. */
  _ensures(_forall(int32_t m, ((form == 1 && m > 0) || (form == 2 && m >= 0)) ==>
                                (return != 2 && return != 4 && (return == 1 ==> m > cmp) && (return == 3 ==> m >= cmp))))
  _ensures(_forall(int32_t m, ((form == 3 && m < 0) || (form == 4 && m <= 0)) ==>
                                (return != 1 && return != 3 && (return == 2 ==> m < cmp) && (return == 4 ==> m <= cmp))))
{
  if (form == 1U) return cmp <= 0 ? 1U : 0U;
  if (form == 2U) return cmp < 0 ? 1U : (cmp == 0 ? 3U : 0U);
  if (form == 3U) return cmp >= 0 ? 2U : 0U;
  if (form == 4U) return cmp > 0 ? 2U : (cmp == 0 ? 4U : 0U);
  return 0U;
}

/* `member op constant` for every member at once: 0 false, 1 true, 2 undecided. The constant is below all members,
 * above them all, at or below them all, at or above them all (each when known). */
static inline uint32_t femu_cel_bound_answer(uint32_t op, bool below, bool above, bool at_lower, bool at_upper)
  _requires(op >= 2 && op <= 7)
  _ensures(return <= 2)
  _ensures(op == 2 ==> return == (below || above ? 0 : at_lower && at_upper ? 1 : 2))
  _ensures(op == 3 ==> return == (below || above ? 1 : at_lower && at_upper ? 0 : 2))
  _ensures(op == 4 ==> return == (above ? 1 : below || at_lower ? 0 : 2))
  _ensures(op == 5 ==> return == (above || at_upper ? 1 : below ? 0 : 2))
  _ensures(op == 6 ==> return == (below ? 1 : above || at_upper ? 0 : 2))
  _ensures(op == 7 ==> return == (below || at_lower ? 1 : above ? 0 : 2))
  /* Soundness: every member `m` on the stated sides of the constant 0 has the answer. */
  _ensures(_forall(int32_t m, ((below ==> m > 0) && (above ==> m < 0) && (at_lower ==> m >= 0) && (at_upper ==> m <= 0) &&
                               return != 2) ==>
                                (return == 1) == ((op == 2 && m == 0) || (op == 3 && m != 0) || (op == 4 && m < 0) ||
                                                  (op == 5 && m <= 0) || (op == 6 && m > 0) || (op == 7 && m >= 0))))
{
  if (op == 2U || op == 3U) {
    if (below || above) return op == 2U ? 0U : 1U;
    if (at_lower && at_upper) return op == 2U ? 1U : 0U;
    return 2U;
  }
  if (op == 4U) return above ? 1U : (below || at_lower ? 0U : 2U);
  if (op == 5U) return above || at_upper ? 1U : (below ? 0U : 2U);
  if (op == 6U) return below ? 1U : (above || at_upper ? 0U : 2U);
  return below || at_lower ? 1U : (above ? 0U : 2U);
}

/* The operator with its operands exchanged: `c op m` is `m mirrored(op) c`. */
static inline uint32_t femu_cel_mirrored(uint32_t op)
  _ensures(return == (op == 4 ? 6 : op == 5 ? 7 : op == 6 ? 4 : op == 7 ? 5 : op))
{
  if (op == 4U || op == 5U) return op + 2U;
  if (op == 6U || op == 7U) return op - 2U;
  return op;
}

/* `v is type` for a value bounded by a value of `kind`: 0 false, 1 true, 2 undecided. The query compares integers and
 * doubles as numbers, so which of the two a member is stays open (types: 1 bytes, 3 float, 4 int, 8 number,
 * 11 string, 12 timestamp). */
static inline uint32_t femu_cel_bound_type(uint32_t kind, uint32_t type)
  _ensures(return == (kind == 2 || kind == 3 ? (type == 8 ? 1 : type == 3 || type == 4 ? 2 : 0) :
                      kind == 4 ? (type == 11 ? 1 : 0) : kind == 6 ? (type == 1 ? 1 : 0) :
                      kind == 7 ? (type == 12 ? 1 : 0) : 2))
{
  if (kind == 2U || kind == 3U) {
    if (type == 3U || type == 4U) return 2U;
    return type == 8U ? 1U : 0U;
  }
  if (kind == 4U) return type == 11U ? 1U : 0U;
  if (kind == 6U) return type == 1U ? 1U : 0U;
  if (kind == 7U) return type == 12U ? 1U : 0U;
  return 2U;
}

#endif
