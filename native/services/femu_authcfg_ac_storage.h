#ifndef FEMU_AUTHCFG_AC_STORAGE_H
#define FEMU_AUTHCFG_AC_STORAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A zero result denotes no elements or a byte count outside the allocation budget. */
static inline size_t femu_authcfg_ac_extent(size_t count, size_t width, size_t limit)
  _ensures((return == 0) == (count == 0 || width == 0 || (_specint)count * (_specint)width > (_specint)limit))
  _ensures(return != 0 ==> ((_specint)return == (_specint)count * (_specint)width && return <= limit))
{
  if (width == 0U || count > limit / width) return 0U;
  return count * width;
}

/* Keep spare slots, start a new vector at its initial capacity, or double a full one without wrapping. */
static inline size_t femu_authcfg_ac_capacity(size_t count, size_t current, size_t initial, size_t limit)
  _ensures(return == (count > current || current > limit ? 0 :
                      (count < current ? current : (current == 0 ? (initial <= limit ? initial : 0) :
                       (current <= limit / 2 ? current * 2 : 0)))))
  _ensures(return == 0 || (count < return && return <= limit))
{
  if (count > current || current > limit) return 0U;
  if (count < current) return current;
  if (current == 0U) return initial > limit ? 0U : initial;
  if (current > limit / 2U) return 0U;
  return current * 2U;
}

/* The registry stores up to 128 fixed-width records. An invalid index maps to the end sentinel. */
static inline size_t femu_authcfg_ac_digest_offset(size_t index, size_t count)
  _ensures(return == (count > 128 || index >= count ? 4096 : index * 32))
  _ensures(return != 4096 ==> (return + 32 <= count * 32 && count * 32 <= 4096))
{
  if (count > 128U || index >= count) return 4096U;
  return index * 32U;
}

/* Append as much as fits, always terminating a nonempty output. A full buffer preserves the already written prefix. */
static inline size_t femu_authcfg_ac_diagnostic_part(_array uint8_t *dst, size_t cap, size_t start, _array const uint8_t *s, size_t len)
  _requires(cap <= dst._length && len <= s._length && (cap == 0 ? start == 0 : start < cap))
  _ensures(dst._length == _old(dst._length))
  _ensures(cap == 0 ==> return == 0)
  _ensures(cap > 0 ==> (return == (len < cap - start ? start + len : cap - 1) && return < cap && dst[return] == 0))
  _ensures(_forall(size_t k, (start <= k && k < return) ==> dst[k] == s[k - start]))
  _ensures(_forall(size_t k, (k < start || (return < k && k < dst._length)) ==> dst[k] == _old(dst[k])))
{
  if (cap == 0U) return 0U;
  size_t copied = len < cap - start ? len : cap - start - 1U;
  size_t i = 0U;
  while (i < copied)
    _invariant(cap > 0 && start < cap && cap <= dst._length && dst._length == _old(dst._length))
    _invariant(i <= copied && copied <= len && len <= s._length && copied < cap - start)
    _invariant(copied == (len < cap - start ? len : cap - start - 1))
    _invariant(_forall(size_t k, (start <= k && k < start + i) ==> dst[k] == s[k - start]))
    _invariant(_forall(size_t k, (k < start || (start + i <= k && k < dst._length)) ==> dst[k] == _old(dst[k])))
    _decreases(copied - i)
  {
    dst[start + i] = s[i];
    i++;
  }
  dst[start + copied] = 0U;
  return start + copied;
}

#endif
