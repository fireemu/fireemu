#ifndef FEMU_WIRE_SCAN_H
#define FEMU_WIRE_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline size_t wire_authority_end(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length)
  _ensures(start <= return && return <= n)
  _ensures(return < n ==> (s[return] == 47 || s[return] == 63 || s[return] == 64))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> (s[j] != 47 && s[j] != 63 && s[j] != 64)))
{
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> (s[j] != 47 && s[j] != 63 && s[j] != 64)))
    _decreases(n - i)
  {
    if (s[i] == 47U || s[i] == 63U || s[i] == 64U) return i;
    i++;
  }
  return i;
}

#endif
