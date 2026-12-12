#ifndef FEMU_SNAPSHOT_BYTES_H
#define FEMU_SNAPSHOT_BYTES_H

#include <stdint.h>

#include "pal.h"

/* Saturate before testing a snapshot against its budget. */
static inline uint64_t scope_bytes_add(uint64_t total, uint64_t extra)
  _ensures(extra <= 18446744073709551615ULL - total ==> return == total + extra)
  _ensures(extra > 18446744073709551615ULL - total ==> return == 18446744073709551615ULL)
{
  if (extra > 18446744073709551615ULL - total) return 18446744073709551615ULL;
  return total + extra;
}

#endif
