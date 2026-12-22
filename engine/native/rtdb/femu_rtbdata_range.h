#ifndef FEMU_RTBDATA_RANGE_H
#define FEMU_RTBDATA_RANGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "pal.h"

/* Both segment tags are below 3. The exclusive endpoint skips the prefix and its entire subtree. */
static inline size_t rtbdata_range_limit(_array uint8_t *hi, _array const uint8_t *prefix, size_t len)
  _requires(prefix._length == len && hi._length > len)
  _ensures(return == len + 1 && hi._length == _old(hi._length) && hi[len] == 3)
  _ensures(_forall(size_t i, i < len ==> hi[i] == prefix[i]))
  _ensures(_forall(size_t i, (len < i && i < hi._length) ==> hi[i] == _old(hi[i])))
{
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && prefix._length == len && hi._length == _old(hi._length) && hi._length > len)
    _invariant(_forall(size_t j, j < i ==> hi[j] == prefix[j]))
    _invariant(_forall(size_t j, (i <= j && j < hi._length) ==> hi[j] == _old(hi[j])))
    _decreases(len - i)
  {
    hi[i] = prefix[i];
  }
  hi[len] = 3U;
  return len + 1U;
}

/* The first lower bound excludes the parent. Each later bound includes the first key above the previous subtree. */
static inline bool rtbdata_range_resume(size_t prefix, bool after, size_t segment, size_t cap,
                                        _out size_t *len, _out bool *included)
  _requires(cap >= 1)
  _ensures(return == ((_specint)prefix + (after ? (_specint)segment : 0) < (_specint)cap))
  _ensures(return ==> (*len == (_specint)prefix + (after ? (_specint)segment + 1 : 0) && *len <= cap))
  _ensures(*included == (return && after))
  _ensures(!return ==> *len == 0)
{
  *len = 0U;
  *included = false;
  if (prefix >= cap) return false;
  if (after) {
    if (segment >= cap - prefix) return false;
    *len = prefix + segment + 1U;
    *included = true;
  } else {
    *len = prefix;
  }
  return true;
}

/* Replace the old prefix with the complete destination prefix. Never form a length that would cross the key buffer. */
static inline bool rtbdata_range_rebase(size_t len, size_t skip, size_t prefix, size_t cap,
                                        _out size_t *tail, _out size_t *joined)
  _ensures(return == (skip <= len && (_specint)len - (_specint)skip + (_specint)prefix <= (_specint)cap))
  _ensures(return ==> (*tail == len - skip && *joined == (_specint)prefix + *tail && *joined <= cap))
  _ensures(!return ==> (*tail == 0 && *joined == 0))
{
  *tail = 0U;
  *joined = 0U;
  if (skip > len || prefix > cap || len - skip > cap - prefix) return false;
  *tail = len - skip;
  *joined = prefix + *tail;
  return true;
}

/* A child path extends the parent by its last complete segment. Zero marks the start of the walk. */
static inline bool rtbdata_walk_segment(size_t parent, size_t child, size_t cap, _out size_t *segment)
  _ensures(return == (parent <= cap && (child == 0 || (parent < child && child <= cap))))
  _ensures(*segment == (return && child != 0 ? child - parent : 0))
  _ensures(return && child != 0 ==> (*segment > 0 && *segment <= cap - parent))
{
  *segment = 0U;
  if (parent > cap) return false;
  if (child == 0U) return true;
  if (child <= parent || child > cap) return false;
  *segment = child - parent;
  return true;
}

#endif
