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

/* The first index whose range does not end before `c` (`count` when every range does). */
static inline size_t femu_rtdb_unit_pair_lower(_array const femu_rtdb_rules_unit_pair_t *pairs, size_t count, uint32_t c)
  _requires(pairs._length == count)
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> pairs[i].b < pairs[j].b)))
  _ensures(return <= count)
  _ensures(_forall(size_t i, i < return ==> pairs[i].b < c))
  _ensures(return == count || pairs[return].b >= c)
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && pairs._length == count)
    _invariant(_forall(size_t i, i < lo ==> pairs[i].b < c))
    _invariant(hi == count || pairs[hi].b >= c)
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (pairs[mid].b < c) {
      _assert(_forall(size_t i, i <= mid ==> pairs[i].b < c));
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  return lo;
}

/* The last index of the chain of ranges from `k` where each range starts right after the one before it ends. */
static inline size_t femu_rtdb_unit_chain_end(_array const femu_rtdb_rules_unit_pair_t *pairs, size_t count, size_t k)
  _requires(pairs._length == count && k < count)
  _ensures(k <= return && return < count)
  _ensures(_forall(size_t j, (k < j && j <= return) ==> (_specint)pairs[j].a == (_specint)pairs[j - 1].b + 1))
  _ensures(return + 1 == count || (_specint)pairs[return + 1].a != (_specint)pairs[return].b + 1)
{
  size_t m = k;
  while (m + 1U < count && (uint32_t)pairs[m + 1U].a == (uint32_t)pairs[m].b + 1U)
    _invariant(k <= m && m < count && pairs._length == count)
    _invariant(_forall(size_t j, (k < j && j <= m) ==> (_specint)pairs[j].a == (_specint)pairs[j - 1].b + 1))
    _decreases(count - m)
  {
    m = m + 1U;
  }
  return m;
}

/* The last unit of the run that `unit` is in, the run of units that the sorted, disjoint ranges all cover or all
 * leave out: in a gap, the unit before the next range starts (0xFFFF after the last); in a range, the end of the
 * chain of ranges that touch it. */
static inline uint32_t femu_rtdb_unit_run_end(_array const femu_rtdb_rules_unit_pair_t *pairs, size_t count, uint16_t unit)
  _requires(pairs._length == count)
  _requires(_forall(size_t i, i < count ==> pairs[i].a <= pairs[i].b))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> pairs[i].b < pairs[j].a)))
  _ensures(return >= unit && return <= 65535)
  _ensures(_forall(size_t i, i < count ==> !(pairs[i].a <= unit && unit <= pairs[i].b)) ==>
             (_forall(size_t i, (i < count && pairs[i].a > unit) ==> return < pairs[i].a) &&
              (return == 65535 || _exists(size_t i, i < count && return + 1 == pairs[i].a))))
  _ensures(_forall(size_t k, (k < count && pairs[k].a <= unit && unit <= pairs[k].b) ==>
             _exists(size_t m, k <= m && m < count && return == pairs[m].b &&
                     _forall(size_t j, (k < j && j <= m) ==> (_specint)pairs[j].a == (_specint)pairs[j - 1].b + 1) &&
                     (m + 1 == count || (_specint)pairs[m + 1].a != (_specint)pairs[m].b + 1))))
{
  size_t lo = femu_rtdb_unit_pair_lower(pairs, count, unit);
  if (lo == count) return 65535U;
  _assert(_forall(size_t k, (lo < k && k < count) ==> pairs[lo].b < pairs[k].a));
  if (pairs[lo].a > unit) return (uint32_t)pairs[lo].a - 1U;
  size_t m = femu_rtdb_unit_chain_end(pairs, count, lo);
  return pairs[m].b;
}

#endif
