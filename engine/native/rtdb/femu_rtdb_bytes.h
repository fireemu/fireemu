#ifndef FEMU_RTDB_BYTES_H
#define FEMU_RTDB_BYTES_H

/* Exact byte comparison with a string literal, proved: the helpers that compared bytes with a literal through strlen
 * and memcmp are macros over femu_rtdb_bytes_is, which take the literal's length from sizeof at compile time. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Whether the `a_len` bytes at `a` are the `b_len` bytes at `b`. */
static inline bool femu_rtdb_bytes_is(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
{
  if (a_len != b_len) return false;
  size_t i = 0U;
  while (i < b_len)
    _invariant(i <= b_len && a_len == b_len && a._length == a_len && b._length == b_len)
    _invariant(_forall(size_t j, j < i ==> a[j] == b[j]))
    _decreases(b_len - i)
  {
    if (a[i] != b[i]) return false;
    i = i + 1U;
  }
  return true;
}

/* The bytes of a string literal and their count. A non-literal argument is a compile error ("" x "" needs a literal),
 * so sizeof cannot silently measure a pointer. */
#define FEMU_RTDB_LIT(lit) ((const uint8_t *)("" lit "")), (sizeof("" lit "") - 1U)

#endif
