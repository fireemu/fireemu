#ifndef FEMU_LISTEN_IDS_H
#define FEMU_LISTEN_IDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Index i represents positive ID i + 1. With at most count active targets the first gap is at most count. */
static inline size_t femu_listen_first_gap(_array const uint8_t *used, size_t count)
  _requires(count <= used._length)
  _ensures(return <= count)
  _ensures(return < count ==> used[return] == 0)
  _ensures(_forall(size_t k, k < return ==> used[k] != 0))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count)
    _invariant(_forall(size_t k, k < i ==> used[k] != 0))
  {
    if (used[i] == 0U) return i;
    size_t next = i + 1U;
    _assert(next > i && next <= count);
    i = next;
  }
  return i;
}

#define FEMU_LISTEN_ADMIT 0U
#define FEMU_LISTEN_NEGATIVE_ID 1U
#define FEMU_LISTEN_MIXED_IDS 2U
#define FEMU_LISTEN_DUPLICATE_ID 3U
#define FEMU_LISTEN_FULL 4U
#define FEMU_LISTEN_MISSING_TYPE 5U

/* Only duplicate and missing-type errors are local to the requested target. */
static inline uint32_t femu_listen_admission(int32_t requested, bool strict_mode, bool has_assigned,
                                              bool duplicate, bool full, bool missing_type)
  _ensures(requested < 0 ==> return == 1)
  _ensures((requested > 0 && strict_mode && has_assigned) ==> return == 2)
  _ensures((requested == 0 || (requested > 0 && (!strict_mode || !has_assigned))) ==>
      ((requested > 0 && duplicate) ? return == 3 :
       (full ? return == 4 : (missing_type ? return == 5 : return == 0))))
{
  if (requested < 0) return FEMU_LISTEN_NEGATIVE_ID;
  if (requested > 0) {
    if (strict_mode && has_assigned) return FEMU_LISTEN_MIXED_IDS;
    if (duplicate) return FEMU_LISTEN_DUPLICATE_ID;
  }
  if (full) return FEMU_LISTEN_FULL;
  if (missing_type) return FEMU_LISTEN_MISSING_TYPE;
  return FEMU_LISTEN_ADMIT;
}

#endif
