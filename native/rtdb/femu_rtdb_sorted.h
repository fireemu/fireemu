#ifndef FEMU_RTDB_SORTED_H
#define FEMU_RTDB_SORTED_H

/* C-with-PAL kernel: the decisions of sorting and searching names and keys (femu_rtdb_request.c for the names of a
 * query of many names, femu_rtdb_ws.inc for the keys of a windowed listener's update). The bytes are compared by
 * memcmp in the glue (a byte loop was about three times slower on short keys); the order is decided here. */

#include <stdbool.h>
#include <stddef.h>

#include "pal.h"

#define FEMU_RTDB_SORTED_SIGN(a, b) ((a) < (b) ? -1 : ((a) > (b) ? 1 : 0))

/* The bytes two texts are compared over: the shorter length. */
static inline size_t femu_rtdb_sorted_common(size_t a_len, size_t b_len)
  _ensures(return <= a_len && return <= b_len && (return == a_len || return == b_len))
{
  return a_len < b_len ? a_len : b_len;
}

/* An order decided by `first` (the sign of the first comparison), and when that ties by `a` against `b`: the bytes,
 * then the shorter first; a name, then its place in the query. */
static inline int femu_rtdb_sorted_then(int first, size_t a, size_t b)
  _ensures(return == (first != 0 ? first : FEMU_RTDB_SORTED_SIGN(a, b)))
{
  if (first != 0) return first;
  return a < b ? -1 : (a > b ? 1 : 0);
}

/* Binary search over [lo, hi): the place probed, and the range left after comparing the item there with the wanted
 * one (`cmp` < 0: the item sorts before it, so the range moves past it; `cmp` > 0: the range ends before it; 0: found,
 * and the range is unchanged). Each step that does not find the item shrinks the range. */
static inline size_t femu_rtdb_bisect_mid(size_t lo, size_t hi)
  _requires(lo < hi)
  _ensures(lo <= return && return < hi && return == lo + (hi - lo) / 2)
{
  return lo + (hi - lo) / 2U;
}

static inline size_t femu_rtdb_bisect_lo(size_t lo, size_t hi, int cmp)
  _requires(lo < hi)
  _ensures(return == (cmp < 0 ? lo + (hi - lo) / 2 + 1 : lo))
{
  return cmp < 0 ? lo + (hi - lo) / 2U + 1U : lo;
}

static inline size_t femu_rtdb_bisect_hi(size_t lo, size_t hi, int cmp)
  _requires(lo < hi)
  _ensures(return == (cmp > 0 ? lo + (hi - lo) / 2 : hi))
{
  return cmp > 0 ? lo + (hi - lo) / 2U : hi;
}

/* The first repeated name of a query, walking its names sorted: at each sorted place that repeats the name before it
 * (`same_here`) and starts the repeats of that name (`same_prev` false), its place in the query `at` is a candidate,
 * and the earliest candidate is kept in `found`. */
static inline size_t femu_rtdb_first_repeat_step(size_t found, bool same_prev, bool same_here, size_t at)
  _ensures(return == ((same_here && !same_prev && at < found) ? at : found))
{
  return same_here && !same_prev && at < found ? at : found;
}

/* Whether a request names more than one credential: `auth`, `access_token` and its Authorization headers. */
static inline bool femu_rtdb_credentials_ambiguous(bool auth, bool access_token, size_t authorization_count)
  _ensures(return == ((auth ? 1 : 0) + (access_token ? 1 : 0) + (_specint)authorization_count > 1))
{
  if (authorization_count > 1U) return true;
  return (auth ? 1U : 0U) + (access_token ? 1U : 0U) + authorization_count > 1U;
}

/* One step of finding the last entry named like a new one: the place so far `slot`, entry `i` named alike or not. */
static inline size_t femu_rtdb_last_match_step(size_t slot, size_t i, bool same)
  _ensures(return == (same ? i : slot))
{
  return same ? i : slot;
}

#endif
