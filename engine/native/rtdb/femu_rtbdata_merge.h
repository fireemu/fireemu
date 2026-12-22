#ifndef FEMU_RTBDATA_MERGE_H
#define FEMU_RTBDATA_MERGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* One bottom-up merge pass. Stop at count, including when doubling would exceed the address space. */
static inline size_t rtbdata_merge_width(size_t width, size_t count)
  _requires(width > 0 && width < count)
  _ensures(return == (2 * (_specint)width < (_specint)count ? 2 * (_specint)width : count))
  _ensures(width < return && return <= count)
{
  if (width >= count - width) return count;
  return width + width;
}

/* Two consecutive runs clipped to the number of items. The next pair, if any, starts at the returned end. */
static inline size_t rtbdata_merge_runs(size_t lo, size_t width, size_t count, _out size_t *middle)
  _requires(lo < count && width > 0)
  _ensures(*middle == ((_specint)lo + width < (_specint)count ? (_specint)lo + width : count))
  _ensures(return == ((_specint)lo + 2 * (_specint)width < (_specint)count ? (_specint)lo + 2 * (_specint)width : count))
  _ensures(lo < *middle && *middle <= return && return <= count)
{
  size_t mid = width < count - lo ? lo + width : count;
  *middle = mid;
  return width < count - mid ? mid + width : count;
}

/* Move exactly the cursor whose item was consumed. The destination is the start of the pair plus both consumption counts. */
static inline size_t rtbdata_merge_step(size_t mid, size_t hi, bool left_first, size_t *left, size_t *right,
                                         _out size_t *dest)
  _requires(*left <= mid && mid <= *right && *right <= hi && (*left < mid || *right < hi))
  _ensures(*dest == (_specint)_old(*left) + (_specint)_old(*right) - mid && *dest < hi)
  _ensures(*left <= mid && mid <= *right && *right <= hi && return < hi)
  _ensures((_specint)*left + (_specint)*right - mid == (_specint)*dest + 1)
  _ensures((_old(*right) == hi || (_old(*left) < mid && left_first)) ==>
           (return == _old(*left) && *left == return + 1 && *right == _old(*right)))
  _ensures(!(_old(*right) == hi || (_old(*left) < mid && left_first)) ==>
           (return == _old(*right) && *right == return + 1 && *left == _old(*left)))
{
  size_t i = *left;
  size_t j = *right;
  *dest = i + (j - mid);
  if (j == hi || (i < mid && left_first)) {
    *left = i + 1U;
    return i;
  }
  *right = j + 1U;
  return j;
}

/* A pair of count-element work arrays, or zero if the second cannot be represented. */
static inline size_t rtbdata_merge_workspace(size_t count, size_t max_items)
  _ensures((_specint)return == (2 * (_specint)count <= (_specint)max_items ? 2 * (_specint)count : 0))
  _ensures(return > 0 ==> (count < return && return <= max_items))
{
  return count > max_items / 2U ? 0U : count + count;
}

/* Invert the permutation supplied by the map order. Equal paths are visited in increasing rank. */
static inline void rtbdata_merge_rank(_array const size_t *order, _array uint64_t *rank, size_t count)
  _requires(order._length == count && rank._length == count && count <= 18446744073709551615)
  _requires(_forall(size_t i, i < count ==> order[i] < count))
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> order[i] != order[j])))
  _ensures(rank._length == count)
  _ensures(_forall(size_t i, i < count ==> rank[order[i]] == i))
{
  for (size_t i = 0U; i < count; i++)
    _invariant(i <= count && count == order._length && count == rank._length)
    _invariant(_forall(size_t j, j < count ==> order[j] < count))
    _invariant(_forall(size_t j, _forall(size_t k, (j < k && k < count) ==> order[j] != order[k])))
    _invariant(_forall(size_t j, j < i ==> rank[order[j]] == j))
    _decreases(count - i)
  {
    size_t at = order[i];
    rank[at] = (uint64_t)i;
  }
}

#endif
