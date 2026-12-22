#ifndef FEMU_RTDB_REQUEST_INDEX_H
#define FEMU_RTDB_REQUEST_INDEX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A value index is named .value. A child index uses exactly the path bytes. No other order requires a name. */
static inline bool req_index_write(uint32_t order, _array const uint8_t *text, size_t len, _array uint8_t *out, size_t cap)
  _requires(len <= text._length && cap <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(return == ((order == 2 && cap >= 7) || (order == 3 && cap > len)))
  _ensures(return && order == 2 ==> (out[0] == 46 && out[1] == 118 && out[2] == 97 && out[3] == 108 &&
                                     out[4] == 117 && out[5] == 101 && out[6] == 0))
  _ensures(return && order == 3 ==> (out[len] == 0 && _forall(size_t k, k < len ==> out[k] == text[k])))
  _ensures(_forall(size_t k, (k < out._length && (!return || (order == 2 ? k >= 7 : k > len))) ==> out[k] == _old(out[k])))
{
  if (order == 2U) {
    if (cap < 7U) return false;
    out[0] = '.';
    out[1] = 'v';
    out[2] = 'a';
    out[3] = 'l';
    out[4] = 'u';
    out[5] = 'e';
    out[6] = 0U;
    return true;
  }
  if (order != 3U || cap <= len) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length && len < cap && cap <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t k, k < i ==> out[k] == text[k]))
    _invariant(_forall(size_t k, (i <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(len - i)
  {
    out[i] = text[i];
    i++;
  }
  out[len] = 0U;
  return true;
}

#endif
