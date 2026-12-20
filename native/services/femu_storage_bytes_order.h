#ifndef FEMU_STORAGE_BYTES_ORDER_H
#define FEMU_STORAGE_BYTES_ORDER_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Byte strings in lexicographic order of unsigned bytes, a prefix first (Rust's `[u8]` order, `str::cmp`): the order
 * a V4 signed URL's canonical query sorts its (name, value) pairs in (femu_storage_xml.c). -1, 0 or 1. */
static inline int femu_storage_bytes_cmp(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a_len <= a._length && b_len <= b._length)
  _ensures(return == -1 || return == 0 || return == 1)
  _ensures(_forall(size_t p, (p < a_len && p < b_len && a[p] != b[p] && _forall(size_t j, j < p ==> a[j] == b[j])) ==>
                              return == (a[p] < b[p] ? -1 : 1)))
  _ensures(_forall(size_t j, (j < a_len && j < b_len) ==> a[j] == b[j]) ==>
           return == (a_len > b_len ? 1 : a_len < b_len ? -1 : 0))
{
  size_t n = a_len < b_len ? a_len : b_len;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= a_len && n <= b_len && a_len <= a._length && b_len <= b._length)
    _invariant(n == (a_len < b_len ? a_len : b_len))
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(n - i)
  {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    i++;
  }
  if (a_len > b_len) return 1;
  if (a_len < b_len) return -1;
  return 0;
}

#endif
