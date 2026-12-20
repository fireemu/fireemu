#ifndef FEMU_FN_CORE_BYTES_H
#define FEMU_FN_CORE_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Append exactly one metadata slice, preserving both the earlier fields and the unused suffix. */
static inline size_t append_metadata(_array uint8_t *storage, size_t used, _array const uint8_t *bytes, size_t len)
  _requires(used <= storage._length && len <= storage._length - used && len <= bytes._length)
  _ensures(storage._length == _old(storage._length))
  _ensures((_specint)return == (_specint)used + len && return <= storage._length)
  _ensures(_forall(size_t i, (used <= i && i < return) ==> storage[i] == bytes[i - used]))
  _ensures(_forall(size_t i, (i < storage._length && (i < used || return <= i)) ==> storage[i] == _old(storage[i])))
{
  size_t i = used;
  while (i - used < len)
    _invariant(storage._length == _old(storage._length))
    _invariant(used <= i && i <= storage._length && i - used <= len)
    _invariant(used <= storage._length && len <= storage._length - used && len <= bytes._length)
    _invariant(_forall(size_t k, (used <= k && k < i) ==> storage[k] == bytes[k - used]))
    _invariant(_forall(size_t k, (k < storage._length && (k < used || i <= k)) ==> storage[k] == _old(storage[k])))
    _decreases(len - (i - used))
  {
    storage[i] = bytes[i - used];
    i++;
  }
  return i;
}

/* Skip complete ./ prefixes only. An unmatched trailing dot is part of the remaining path. */
static inline size_t femu_fn_relative_start(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return <= len && return % 2 == 0)
  _ensures(_forall(size_t i, i < return ==> path[i] == (i % 2 == 0 ? 46 : 47)))
  _ensures(len - return < 2 || path[return] != 46 || path[return + 1] != 47)
{
  size_t at = 0U;
  while (len - at >= 2U)
    _invariant(at <= len && len <= path._length && at % 2 == 0)
    _invariant(_forall(size_t i, i < at ==> path[i] == (i % 2 == 0 ? 46 : 47)))
    _decreases(len - at)
  {
    if (path[at] != '.' || path[at + 1U] != '/') return at;
    at += 2U;
  }
  return at;
}

#endif
