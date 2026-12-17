#ifndef FEMU_RTDB_RULES_UNIT_SCAN_H
#define FEMU_RTDB_RULES_UNIT_SCAN_H
/* Lookups in the sorted Java character tables of femu_rtdb_rules_java_case.h, shared by the rules evaluator and the
 * regex reader. Proved with C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules_java_case.h"
#include "pal.h"

/* Whether `c` lies in one of the sorted, disjoint ranges `pairs[i].a..pairs[i].b`. */
static inline bool femu_rtdb_unit_pair_find(_array const femu_rtdb_rules_unit_pair_t *pairs, size_t count, uint32_t c)
  _requires(pairs._length == count)
  _requires(_forall(size_t i, i < count ==> pairs[i].a <= pairs[i].b))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> pairs[i].b < pairs[j].a)))
  _ensures(return == _exists(size_t i, i < count && pairs[i].a <= c && c <= pairs[i].b))
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && pairs._length == count)
    _invariant(_forall(size_t i, i < lo ==> pairs[i].b < c))
    _invariant(_forall(size_t i, (hi <= i && i < count) ==> c < pairs[i].a))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (pairs[mid].b < c) {
      _assert(_forall(size_t i, i <= mid ==> pairs[i].b < c));
      lo = mid + 1U;
    } else if (pairs[mid].a > c) {
      _assert(_forall(size_t i, (mid <= i && i < count) ==> c < pairs[i].a));
      hi = mid;
    } else {
      return true;
    }
  }
  return false;
}

/* What the table sorted by strictly increasing `a` maps `unit` to (its `b`), `unit` itself when it has no entry. */
static inline uint16_t femu_rtdb_unit_mapped(_array const femu_rtdb_rules_unit_pair_t *table, size_t count, uint16_t unit)
  _requires(table._length == count)
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> table[i].a < table[j].a)))
  _ensures(_forall(size_t i, (i < count && table[i].a == unit) ==> return == table[i].b))
  _ensures(_forall(size_t i, i < count ==> table[i].a != unit) ==> return == unit)
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && table._length == count)
    _invariant(_forall(size_t i, i < lo ==> table[i].a < unit))
    _invariant(_forall(size_t i, (hi <= i && i < count) ==> unit < table[i].a))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (table[mid].a < unit) {
      _assert(_forall(size_t i, i <= mid ==> table[i].a < unit));
      lo = mid + 1U;
    } else if (table[mid].a > unit) {
      _assert(_forall(size_t i, (mid <= i && i < count) ==> unit < table[i].a));
      hi = mid;
    } else {
      return table[mid].b;
    }
  }
  return unit;
}

#endif
