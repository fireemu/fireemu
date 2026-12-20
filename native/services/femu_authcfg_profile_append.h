#ifndef FEMU_AUTHCFG_PROFILE_APPEND_H
#define FEMU_AUTHCFG_PROFILE_APPEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Append a spelling to the manifest, preserving the terminator and leaving the entire buffer unchanged on failure. */
static inline bool femu_profile_append(_array uint8_t *dst, size_t cap, size_t *used, _array const uint8_t *src, size_t len)
  _requires(cap <= dst._length && len <= src._length)
  _ensures(dst._length == _old(dst._length))
  _ensures(return == (_old(*used) < cap && len < cap - _old(*used)))
  _ensures(!return ==> *used == _old(*used))
  _ensures(!return ==> _forall(size_t k, k < dst._length ==> dst[k] == _old(dst[k])))
  _ensures(return ==> (*used == _old(*used) + len && *used < cap && dst[*used] == 0))
  _ensures(return ==> _forall(size_t k, k < len ==> dst[_old(*used) + k] == src[k]))
  _ensures(return ==> _forall(size_t k, (k < _old(*used) || (*used < k && k < dst._length)) ==> dst[k] == _old(dst[k])))
{
  size_t start = *used;
  if (start >= cap || len >= cap - start) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= src._length && cap <= dst._length && dst._length == _old(dst._length))
    _invariant(start == _old(*used) && start < cap && len < cap - start)
    _invariant(_forall(size_t k, k < i ==> dst[start + k] == src[k]))
    _invariant(_forall(size_t k, (k < start || (start + i <= k && k < dst._length)) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    dst[start + i] = src[i];
    i++;
  }
  dst[start + len] = 0U;
  *used = start + len;
  return true;
}

#endif
