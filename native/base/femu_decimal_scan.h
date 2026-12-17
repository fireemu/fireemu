#ifndef FEMU_DECIMAL_SCAN_H
#define FEMU_DECIMAL_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline size_t femu_decimal_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] < 48 || s[return] > 57))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] >= 48 && s[j] <= 57)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(n - i)
  {
    if (s[i] < 48U || s[i] > 57U) return i;
    i++;
  }
  return i;
}

#endif
