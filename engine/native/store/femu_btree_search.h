#ifndef FEMU_BTREE_SEARCH_H
#define FEMU_BTREE_SEARCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Finds the maximal contiguous span `[return, *out_hi)` of entries equal to `target_pfx`
 * within a sorted array `prefixes[0..count)`. When absent, `return == *out_hi` is the
 * insertion point (first index with `prefixes[i] > target_pfx`, or `count`). */
static inline uint32_t femu_btree_prefix_span(_array const uint64_t *prefixes,
                                              uint32_t count,
                                              uint64_t target_pfx,
                                              _out uint32_t *out_hi)
  _requires(prefixes._length == count)
  _requires(_forall(uint32_t i, _forall(uint32_t j, (i < j && j < count) ==> prefixes[i] <= prefixes[j])))
  _ensures(return <= *out_hi && *out_hi <= count)
  _ensures(_forall(uint32_t k, k < return ==> prefixes[k] < target_pfx))
  _ensures(_forall(uint32_t k, (return <= k && k < *out_hi) ==> prefixes[k] == target_pfx))
  _ensures(_forall(uint32_t k, (*out_hi <= k && k < count) ==> prefixes[k] > target_pfx))
{
  uint32_t lo = 0U;
  uint32_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count)
    _invariant(_forall(uint32_t k, k < lo ==> prefixes[k] < target_pfx))
    _invariant(_forall(uint32_t k, (hi <= k && k < count) ==> prefixes[k] >= target_pfx))
    _decreases(hi - lo)
  {
    uint32_t mid = lo + (hi - lo) / 2U;
    if (prefixes[mid] < target_pfx) {
      lo = mid + 1U;
    } else {
      hi = mid;
    }
  }
  if (lo >= count || prefixes[lo] != target_pfx) {
    *out_hi = lo;
    return lo;
  }
  uint32_t span_hi = (prefixes[count - 1U] == target_pfx) ? count : lo + 1U;
  while (span_hi < count && prefixes[span_hi] == target_pfx)
    _invariant(lo < span_hi && span_hi <= count)
    _invariant(_forall(uint32_t k, k < lo ==> prefixes[k] < target_pfx))
    _invariant(_forall(uint32_t k, (lo <= k && k < span_hi) ==> prefixes[k] == target_pfx))
    _decreases(count - span_hi)
  {
    span_hi = span_hi + 1U;
  }
  *out_hi = span_hi;
  return lo;
}

/* One binary-search step for leaf lower_bound (`first >= target` with exact-match short-circuit).
 * `cmp` is `sign(key[mid] - target)`. Returns `true` on exact match (`*out_lo == mid`). */
static inline bool femu_btree_leaf_bsearch_step(uint32_t lo,
                                                uint32_t hi,
                                                int32_t cmp,
                                                _out uint32_t *out_lo,
                                                _out uint32_t *out_hi)
  _requires(lo < hi)
  _ensures(*out_lo <= *out_hi && *out_hi <= hi && *out_lo >= lo)
  _ensures(return == (cmp == 0))
  _ensures(cmp < 0 ==> (*out_lo == lo + (hi - lo) / 2U + 1U && *out_hi == hi))
  _ensures(cmp > 0 ==> (*out_lo == lo && *out_hi == lo + (hi - lo) / 2U))
  _ensures(cmp == 0 ==> (*out_lo == lo + (hi - lo) / 2U && *out_hi == lo + (hi - lo) / 2U))
  _ensures(!return ==> (*out_hi - *out_lo < hi - lo))
{
  uint32_t mid = lo + (hi - lo) / 2U;
  if (cmp < 0) {
    *out_lo = mid + 1U;
    *out_hi = hi;
    return false;
  }
  if (cmp > 0) {
    *out_lo = lo;
    *out_hi = mid;
    return false;
  }
  *out_lo = mid;
  *out_hi = mid;
  return true;
}

/* One binary-search step for internal-node child routing (`first > target`, equality moves right).
 * `cmp` is `sign(key[mid] - target)`. */
static inline void femu_btree_internal_bsearch_step(uint32_t lo,
                                                    uint32_t hi,
                                                    int32_t cmp,
                                                    _out uint32_t *out_lo,
                                                    _out uint32_t *out_hi)
  _requires(lo < hi)
  _ensures(*out_lo <= *out_hi && *out_hi <= hi && *out_lo >= lo)
  _ensures(cmp <= 0 ==> (*out_lo == lo + (hi - lo) / 2U + 1U && *out_hi == hi))
  _ensures(cmp > 0 ==> (*out_lo == lo && *out_hi == lo + (hi - lo) / 2U))
  _ensures(*out_hi - *out_lo < hi - lo)
{
  uint32_t mid = lo + (hi - lo) / 2U;
  if (cmp <= 0) {
    *out_lo = mid + 1U;
    *out_hi = hi;
  } else {
    *out_lo = lo;
    *out_hi = mid;
  }
}

/* Full leaf binary search over the sign array `cmps[i] = sign(keys[i] - target)` of a strictly
 * sorted node (`keys[0] < ... < keys[count-1]`), restricted to the matching prefix span `[lo, hi)`.
 * Proves: returns the first index `r` with `keys[r] >= target` (or `count`) and sets `*out_exact`
 * iff `r < count && keys[r] == target`. */
#ifdef C2PULSE
#define FEMU_BTREE_UNUSED(x)
#else
#define FEMU_BTREE_UNUSED(x) ((void)(x))
#endif

static inline uint32_t femu_btree_leaf_search_cmps(_array const int8_t *cmps,
                                                   uint32_t count,
                                                   uint32_t lo,
                                                   uint32_t hi,
                                                   _out bool *out_exact)
  _requires(cmps._length == count && lo <= hi && hi <= count)
  _requires(_forall(uint32_t i, _forall(uint32_t j, (i < j && j < count) ==>
              (cmps[i] <= cmps[j] && (cmps[i] == 0 ==> cmps[j] > 0)))))
  _requires(_forall(uint32_t k, k < lo ==> cmps[k] < 0))
  _requires(_forall(uint32_t k, (hi <= k && k < count) ==> cmps[k] > 0))
  _ensures(lo <= return && return <= hi)
  _ensures(_forall(uint32_t k, k < return ==> cmps[k] < 0))
  _ensures(return < count ==> cmps[return] >= 0)
  _ensures(*out_exact == (return < count && cmps[return] == 0))
{
  FEMU_BTREE_UNUSED(count);
  *out_exact = false;
  uint32_t cur_lo = lo;
  uint32_t cur_hi = hi;
  while (cur_lo < cur_hi)
    _invariant(lo <= cur_lo && cur_lo <= cur_hi && cur_hi <= hi && hi <= count)
    _invariant(!(*out_exact))
    _invariant(_forall(uint32_t k, k < cur_lo ==> cmps[k] < 0))
    _invariant(_forall(uint32_t k, (cur_hi <= k && k < count) ==> cmps[k] > 0))
    _decreases(cur_hi - cur_lo)
  {
    uint32_t mid = cur_lo + (cur_hi - cur_lo) / 2U;
    uint32_t next_lo = 0U;
    uint32_t next_hi = 0U;
    if (femu_btree_leaf_bsearch_step(cur_lo, cur_hi, (int32_t)cmps[mid], &next_lo, &next_hi)) {
      *out_exact = true;
      return next_lo;
    }
    cur_lo = next_lo;
    cur_hi = next_hi;
  }
  *out_exact = false;
  return cur_lo;
}

/* Full internal-node binary search over `cmps[i] = sign(keys[i] - target)` of a strictly sorted
 * node, restricted to the matching prefix span `[lo, hi)`.
 * Proves: returns the first index `r` with `keys[r] > target` (or `count`), routing `keys[r-1] <= target < keys[r]`. */
static inline uint32_t femu_btree_internal_search_cmps(_array const int8_t *cmps,
                                                       uint32_t count,
                                                       uint32_t lo,
                                                       uint32_t hi)
  _requires(cmps._length == count && lo <= hi && hi <= count)
  _requires(_forall(uint32_t i, _forall(uint32_t j, (i < j && j < count) ==>
              (cmps[i] <= cmps[j] && (cmps[i] == 0 ==> cmps[j] > 0)))))
  _requires(_forall(uint32_t k, k < lo ==> cmps[k] < 0))
  _requires(_forall(uint32_t k, (hi <= k && k < count) ==> cmps[k] > 0))
  _ensures(lo <= return && return <= hi)
  _ensures(_forall(uint32_t k, k < return ==> cmps[k] <= 0))
  _ensures(return < count ==> cmps[return] > 0)
{
  FEMU_BTREE_UNUSED(count);
  uint32_t cur_lo = lo;
  uint32_t cur_hi = hi;
  while (cur_lo < cur_hi)
    _invariant(lo <= cur_lo && cur_lo <= cur_hi && cur_hi <= hi && hi <= count)
    _invariant(_forall(uint32_t k, k < cur_lo ==> cmps[k] <= 0))
    _invariant(_forall(uint32_t k, (cur_hi <= k && k < count) ==> cmps[k] > 0))
    _decreases(cur_hi - cur_lo)
  {
    uint32_t mid = cur_lo + (cur_hi - cur_lo) / 2U;
    uint32_t next_lo = 0U;
    uint32_t next_hi = 0U;
    femu_btree_internal_bsearch_step(cur_lo, cur_hi, (int32_t)cmps[mid], &next_lo, &next_hi);
    cur_lo = next_lo;
    cur_hi = next_hi;
  }
  return cur_lo;
}

#endif /* FEMU_BTREE_SEARCH_H */
