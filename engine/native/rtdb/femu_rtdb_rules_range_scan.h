#ifndef FEMU_RTDB_RULES_RANGE_SCAN_H
#define FEMU_RTDB_RULES_RANGE_SCAN_H
/* The search of Java's character class tables (femu_rtdb_rules_java_class.h), proved with C-with-PAL over the table
 * passed in. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules_java_chars.h"
#include "pal.h"

/* Whether `c` lies in one of the sorted, disjoint ranges `ranges[i].lo..ranges[i].hi`. */
static inline bool femu_rtdb_rules_in_ranges(_array const femu_rtdb_rules_unit_range_t *ranges, size_t count, uint32_t c)
  _requires(ranges._length == count)
  _requires(_forall(size_t i, i < count ==> ranges[i].lo <= ranges[i].hi))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> ranges[i].hi < ranges[j].lo)))
  _ensures(return == _exists(size_t i, i < count && ranges[i].lo <= c && c <= ranges[i].hi))
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && ranges._length == count)
    _invariant(_forall(size_t i, i < lo ==> ranges[i].hi < c))
    _invariant(_forall(size_t i, (hi <= i && i < count) ==> c < ranges[i].lo))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    if (ranges[mid].hi < c) {
      _assert(_forall(size_t i, i <= mid ==> ranges[i].hi < c));
      lo = mid + 1U;
    } else if (ranges[mid].lo > c) {
      _assert(_forall(size_t i, (mid <= i && i < count) ==> c < ranges[i].lo));
      hi = mid;
    } else {
      return true;
    }
  }
  return false;
}

#endif
