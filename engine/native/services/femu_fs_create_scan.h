#ifndef FEMU_FS_CREATE_SCAN_H
#define FEMU_FS_CREATE_SCAN_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FS_PATH_BOUNDARY(s, i, len) ((s)[i] == 47 || ((s)[i] == 37 && (_specint)i + 3 <= (_specint)(len) && (s)[i + 1] == 50 && ((s)[i + 2] == 70 || (s)[i + 2] == 102)))

/* The first raw slash or percent-encoded slash in the unconsumed collection path. */
static inline size_t femu_fs_collection_boundary(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> FEMU_FS_PATH_BOUNDARY(s, return, len))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> !FEMU_FS_PATH_BOUNDARY(s, j, len)))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> !FEMU_FS_PATH_BOUNDARY(s, j, len)))
    _decreases(len - i)
  {
    if (s[i] == 47U) return i;
    if (s[i] == 37U && len - i >= 3U && s[i + 1U] == 50U && (s[i + 2U] == 70U || s[i + 2U] == 102U)) return i;
    i++;
  }
  return len;
}

#endif
