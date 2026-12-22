#ifndef FEMU_FS_QUERY_ZIGZAG_H
#define FEMU_FS_QUERY_ZIGZAG_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Proof group: zigzag */

/* The first position in this member that can still meet the join target. Every skipped position is strictly too small. */
static inline size_t femu_fs_query_seek(_array const uint64_t *positions, size_t count, size_t cursor, uint64_t target)
  _requires(cursor <= count && count <= positions._length)
  _ensures(cursor <= return && return <= count)
  _ensures(return < count ==> positions[return] >= target)
  _ensures(_forall(size_t j, cursor <= j && j < return ==> positions[j] < target))
{
  size_t i = cursor;
  while (i < count)
    _invariant(cursor <= i && i <= count && count <= positions._length)
    _invariant(_forall(size_t j, cursor <= j && j < i ==> positions[j] < target))
    _decreases(count - i)
  {
    if (positions[i] >= target) return i;
    i++;
  }
  return count;
}

#endif
