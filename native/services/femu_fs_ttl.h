#ifndef FEMU_FS_TTL_H
#define FEMU_FS_TTL_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Firestore timestamps are bounded to years 1 through 9999. A whole-second offset preserves the fractional part. */
static inline bool femu_fs_ttl_before(int64_t seconds, uint32_t nanos, uint32_t offset, int64_t now, uint32_t fraction)
  _requires(seconds <= 253402300799LL)
  _ensures(return == (seconds + (int64_t)offset < now || (seconds + (int64_t)offset == now && nanos < fraction)))
{
  int64_t expires = seconds + (int64_t)offset;
  return expires < now || (expires == now && nanos < fraction);
}

#endif
