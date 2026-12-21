#ifndef FEMU_APPCHECK_RUNTIME_ID_H
#define FEMU_APPCHECK_RUNTIME_ID_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Return the offset of a zero byte, or the length if the whole ID fits a C string unchanged. */
static inline size_t femu_appcheck_id_zero(_array const uint8_t *id, size_t length)
  _requires(length <= id._length)
  _ensures(return <= length)
  _ensures(return < length ==> id[return] == 0)
  _ensures(return == length ==> _forall(size_t k, k < length ==> id[k] != 0))
{
  size_t i = length;
  while (i > 0U)
    _invariant(i <= length && length <= id._length)
    _invariant(_forall(size_t k, (i <= k && k < length) ==> id[k] != 0))
    _decreases(i)
  {
    size_t prior = i - 1U;
    if (id[prior] == 0U) return prior;
    i = prior;
  }
  return length;
}

#endif
