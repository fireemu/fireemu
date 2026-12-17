#ifndef FEMU_RTDB_KEY_SCAN_H
#define FEMU_RTDB_KEY_SCAN_H
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_RTDB_CONT(b) ((b) >= 128 && (b) <= 191)

static inline size_t rtdb_char_start(_array const uint8_t *s, size_t at)
  _requires(at < s._length)
  _ensures(return <= at && at - return <= 3)
  _ensures(return == 0 || at - return == 3 || !FEMU_RTDB_CONT(s[return]))
  _ensures(_forall(size_t j, (return < j && j <= at) ==> FEMU_RTDB_CONT(s[j])))
{
  size_t i = at;
  while (i > 0U && at - i < 3U)
    _invariant(i <= at && at < s._length && at - i <= 3)
    _invariant(_forall(size_t j, (i < j && j <= at) ==> FEMU_RTDB_CONT(s[j])))
    _decreases(i)
  {
    if (!FEMU_RTDB_CONT(s[i])) return i;
    i--;
  }
  return i;
}

#endif
