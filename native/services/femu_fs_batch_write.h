#ifndef FEMU_FS_BATCH_WRITE_H
#define FEMU_FS_BATCH_WRITE_H

#include "femu_slice.h"

/* A malformed timestamp gets the missing-zone diagnostic if neither UTC suffix nor a sign after the date is present. */
static inline bool femu_fs_batch_zone_missing(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(len == 0 ==> return)
  _ensures(return && len > 0 ==> text[len - 1] != 90 && text[len - 1] != 122)
  _ensures(return ==> _forall(size_t j, (10 <= j && j < len) ==> (text[j] != 43 && text[j] != 45)))
{
  if (len > 0U && (text[len - 1U] == 90U || text[len - 1U] == 122U)) return false;
  size_t i = 10U;
  while (i < len)
    _invariant(i >= 10)
    _invariant(_forall(size_t j, (10 <= j && j < i && j < len) ==> (text[j] != 43 && text[j] != 45)))
  {
    if (text[i] == 43U || text[i] == 45U) return false;
    i = i + 1U;
  }
  return true;
}

#endif
