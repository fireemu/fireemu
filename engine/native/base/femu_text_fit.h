#ifndef FEMU_TEXT_FIT_H
#define FEMU_TEXT_FIT_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A text from outside for a place that keeps it as a C string of `cap` bytes (0: any length): 0 it fits whole, 1 it holds
 * a NUL, where the C string would end, 2 it is too long. */
static inline uint32_t femu_text_fit(_array const uint8_t *p, size_t n, size_t cap)
  _requires(n <= p._length)
  _ensures(return <= 2)
  _ensures((return == 1) == _exists(size_t k, k < n && p[k] == 0))
  _ensures((return == 2) == (cap != 0 && n >= cap && _forall(size_t k, k < n ==> p[k] != 0)))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= p._length)
    _invariant(_forall(size_t k, k < i ==> p[k] != 0))
    _decreases(n - i)
  {
    if (p[i] == 0U) return 1U;
  }
  if (cap != 0U && n >= cap) return 2U;
  return 0U;
}
#endif
