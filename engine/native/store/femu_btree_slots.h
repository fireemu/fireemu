#ifndef FEMU_BTREE_SLOTS_H
#define FEMU_BTREE_SLOTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_cow_btree.h"
#include "pal.h"

/* The slot arithmetic of a B+tree node: shifting its prefix array, sizing the halves of a split and of a merge, and
 * choosing the entries a range scan visits. The pointer arrays beside the prefixes move by the same indexes. */

/* Copy the first `count` prefixes of `src`. */
static inline void femu_btree_prefixes_copy(_array uint64_t *dst, _array const uint64_t *src, uint32_t count)
  _requires(count <= dst._length && count <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(uint32_t k, k < count ==> dst[k] == src[k]))
  _ensures(_forall(uint32_t k, (k >= count && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  uint32_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= dst._length && count <= src._length && dst._length == _old(dst._length))
    _invariant(_forall(uint32_t k, k < i ==> dst[k] == src[k]))
    _invariant(_forall(uint32_t k, (k >= i && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(count - i)
  {
    dst[i] = src[i];
    i = i + 1U;
  }
}

/* Open slot `idx` among the first `count` prefixes, in place, and store `pfx` there. */
static inline void femu_btree_prefixes_open(_array uint64_t *p, uint32_t count, uint32_t idx, uint64_t pfx)
  _requires(idx <= count && count < p._length)
  _ensures(p._length == _old(p._length))
  _ensures(_forall(uint32_t k, k < idx ==> p[k] == _old(p[k])))
  _ensures(p[idx] == pfx)
  _ensures(_forall(uint32_t k, (k >= idx && k < count) ==> p[k + 1] == _old(p[k])))
  _ensures(_forall(uint32_t k, (k > count && k < p._length) ==> p[k] == _old(p[k])))
{
  uint32_t i = count;
  while (i > idx)
    _invariant(idx <= i && i <= count && count < p._length && p._length == _old(p._length))
    _invariant(_forall(uint32_t k, k < i ==> p[k] == _old(p[k])))
    _invariant(_forall(uint32_t k, (k >= i && k < count) ==> p[k + 1] == _old(p[k])))
    _invariant(_forall(uint32_t k, (k > count && k < p._length) ==> p[k] == _old(p[k])))
    _decreases(i)
  {
    p[i] = p[i - 1U];
    i = i - 1U;
  }
  p[idx] = pfx;
}

/* Close slot `idx` among the first `count` prefixes, in place. Slot `count - 1` keeps its old value. */
static inline void femu_btree_prefixes_close(_array uint64_t *p, uint32_t count, uint32_t idx)
  _requires(idx < count && count <= p._length)
  _ensures(p._length == _old(p._length))
  _ensures(_forall(uint32_t k, k < idx ==> p[k] == _old(p[k])))
  _ensures(_forall(uint32_t k, (k > idx && k < count) ==> p[k - 1] == _old(p[k])))
  _ensures(_forall(uint32_t k, (k >= count - 1 && k < p._length) ==> p[k] == _old(p[k])))
{
  uint32_t i = idx;
  while (i < count - 1U)
    _invariant(idx <= i && i <= count - 1 && 0 < count && count <= p._length && p._length == _old(p._length))
    _invariant(_forall(uint32_t k, k < idx ==> p[k] == _old(p[k])))
    _invariant(_forall(uint32_t k, (k > idx && k <= i) ==> p[k - 1] == _old(p[k])))
    _invariant(_forall(uint32_t k, (k >= i && k < p._length) ==> p[k] == _old(p[k])))
    _decreases(count - 1 - i)
  {
    p[i] = p[i + 1U];
    i = i + 1U;
  }
}

/* Copy the `count` prefixes of `src` into `dst` without slot `idx`. */
static inline void femu_btree_prefixes_remove(_array uint64_t *dst, _array const uint64_t *src, uint32_t count,
                                              uint32_t idx)
  _requires(idx < count && count <= src._length && count <= dst._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(_forall(uint32_t k, k < idx ==> dst[k] == src[k]))
  _ensures(_forall(uint32_t k, (k > idx && k < count) ==> dst[k - 1] == src[k]))
  _ensures(_forall(uint32_t k, (k >= count - 1 && k < dst._length) ==> dst[k] == _old(dst[k])))
{
  uint32_t i = 0U;
  while (i < idx)
    _invariant(i <= idx && idx < count && count <= src._length && count <= dst._length)
    _invariant(dst._length == _old(dst._length))
    _invariant(_forall(uint32_t k, k < i ==> dst[k] == src[k]))
    _invariant(_forall(uint32_t k, (k >= i && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(idx - i)
  {
    dst[i] = src[i];
    i = i + 1U;
  }
  uint32_t at = idx + 1U;
  while (at < count)
    _invariant(idx < at && at <= count && count <= src._length && count <= dst._length)
    _invariant(dst._length == _old(dst._length))
    _invariant(_forall(uint32_t k, k < idx ==> dst[k] == src[k]))
    _invariant(_forall(uint32_t k, (k > idx && k < at) ==> dst[k - 1] == src[k]))
    _invariant(_forall(uint32_t k, (k >= at - 1 && k < dst._length) ==> dst[k] == _old(dst[k])))
    _decreases(count - at)
  {
    dst[at - 1U] = src[at];
    at = at + 1U;
  }
}

/* Whether a byte slice of `len` bytes can be read: only an empty one may come without a pointer. */
static inline bool femu_btree_slice_ok(bool has_bytes, uint64_t len)
  _ensures(return == (has_bytes || len == 0))
{
  if (has_bytes) return true;
  return len == 0U;
}

/* The number of keys in the right node after `total` items split at `mid`: an internal node gives item `mid` to its
 * parent. Neither half is underfull or overfull. */
static inline uint32_t femu_btree_split_right_count(bool leaf, uint32_t total, uint32_t mid)
  _requires(total == FEMU_BTREE_MAX_KEYS + 1U && mid == total / 2U)
  _ensures(leaf ==> mid + return == total)
  _ensures(!leaf ==> mid + 1U + return == total)
  _ensures(return >= FEMU_BTREE_MIN_KEYS && return <= FEMU_BTREE_MAX_KEYS)
{
  if (leaf) return total - mid;
  return total - mid - 1U;
}

/* The number of keys two siblings hold once merged: an internal pair takes its separator down from the parent. A merge
 * happens only when one side is short and the other cannot lend (btree_rebalance_plan), so the result fits a node. */
static inline uint32_t femu_btree_merged_count(bool leaf, uint32_t left, uint32_t right)
  _requires(left <= FEMU_BTREE_MIN_KEYS && right <= FEMU_BTREE_MIN_KEYS)
  _requires(left < FEMU_BTREE_MIN_KEYS || right < FEMU_BTREE_MIN_KEYS)
  _ensures(leaf ==> return == left + right)
  _ensures(!leaf ==> return == left + right + 1U)
  _ensures(return <= FEMU_BTREE_MAX_KEYS)
{
  if (leaf) return left + right;
  return left + right + 1U;
}

/* The slot just past a searched key: `at` is the first slot whose key is not before the search key and `exact` says
 * that it holds that key. With `past_equal` an equal key is passed too. An internal node descends into the child at
 * this slot, and a scan that includes its end bound, or excludes its start bound, uses the same slot. */
static inline uint32_t femu_btree_bound_slot(uint32_t at, bool exact, bool past_equal)
  _requires((exact && past_equal) ==> at < 4294967295)
  _ensures((exact && past_equal) ==> return == at + 1)
  _ensures(!(exact && past_equal) ==> return == at)
{
  if (!exact) return at;
  if (!past_equal) return at;
  return at + 1U;
}

/* How many leading bytes the search key is known to share with every key under child `ci`, given that it shares `known`
 * with every key under this node, and `shared` with this node's `count` separators. A child between two separators
 * inherits what they share (FemuBtreePrefixOrder.between_shares). An outer child inherits only `known`. */
static inline uint32_t femu_btree_child_known(uint32_t known, uint32_t shared, uint32_t ci, uint32_t count)
  _ensures((ci > 0 && ci < count && shared > known) ==> return == shared)
  _ensures(!(ci > 0 && ci < count && shared > known) ==> return == known)
{
  if (ci == 0U) return known;
  if (ci >= count) return known;
  if (shared <= known) return known;
  return shared;
}

/* Whether a scan range holds no key. `order` is the sign of the start key against the end key. */
static inline bool femu_btree_range_empty(bool start_bounded, bool start_excluded, bool end_bounded, bool end_excluded,
                                          int32_t order)
  _ensures(return == (start_bounded && end_bounded && (order > 0 || (order == 0 && (start_excluded || end_excluded)))))
{
  if (!start_bounded) return false;
  if (!end_bounded) return false;
  if (order > 0) return true;
  if (order < 0) return false;
  if (start_excluded) return true;
  return end_excluded;
}

/* How many of `available` entries to take when at most `left` more are wanted, or all of them without a limit. */
static inline uint32_t femu_btree_scan_take(uint32_t available, bool limited, uint64_t left)
  _ensures(return <= available)
  _ensures((!limited || left >= (uint64_t)available) ==> return == available)
  _ensures((limited && left < (uint64_t)available) ==> (uint64_t)return == left)
{
  if (!limited) return available;
  if (left >= (uint64_t)available) return available;
  return (uint32_t)left;
}

/* The slot a scan enters a node of `count` keys at when no bound cuts it: its low edge, or its high edge backward. */
static inline uint32_t femu_btree_edge_slot(bool forward, uint32_t count)
  _ensures(forward ==> return == 0)
  _ensures(!forward ==> return == count)
{
  if (forward) return 0U;
  return count;
}

/* The child after `idx` in scan order, when btree_frame_step allows the step. */
static inline uint32_t femu_btree_next_child(bool forward, uint32_t idx, uint32_t count)
  _requires(forward ? idx < count : idx > 0)
  _ensures(forward ==> return == idx + 1)
  _ensures(!forward ==> return + 1 == idx)
  _ensures(idx <= count ==> return <= count)
{
  (void)count;
  if (forward) return idx + 1U;
  return idx - 1U;
}

/* The next entry of a leaf after `done` of its window [lo, hi) were visited, from the low end or from the high end. */
static inline uint32_t femu_btree_scan_slot(uint32_t lo, uint32_t hi, bool forward, uint32_t done)
  _requires(lo <= hi && done < hi - lo)
  _ensures(return >= lo && return < hi)
  _ensures(forward ==> return - lo == done)
  _ensures(!forward ==> hi - 1 - return == done)
{
  if (forward) return lo + done;
  return hi - 1U - done;
}

#endif /* FEMU_BTREE_SLOTS_H */
