#ifndef FEMU_FS_SUM_PAL_H
#define FEMU_FS_SUM_PAL_H

#include "pal.h"

#include <stdbool.h>
#include <stdint.h>

/* Before each contribution the sum has at most UINT64_MAX - 1 terms.
 * Its high limb is therefore strictly inside the signed 64-bit range. */
static inline void femu_fs_sum_add(int64_t hi, uint64_t lo, int64_t value,
                                   _out int64_t *out_hi, _out uint64_t *out_lo)
  _requires(hi > -9223372036854775807LL - 1LL && hi < 9223372036854775807LL)
  _ensures(*out_hi == hi + (*out_lo < lo ? 1 : 0) - (value < 0 ? 1 : 0))
  _ensures(*out_lo == lo + (uint64_t)value)
{
  uint64_t next_lo = lo + (uint64_t)value;
  int64_t carry = next_lo < lo ? 1LL : 0LL;
  int64_t sign = value < 0LL ? 1LL : 0LL;
  *out_hi = hi + (carry - sign);
  *out_lo = next_lo;
}

static inline bool femu_fs_sum_fits_i64(int64_t hi, uint64_t lo)
  _ensures(return == (lo <= 9223372036854775807ULL ? hi == 0LL : hi == -1LL))
{
  return hi == (lo <= 9223372036854775807ULL ? 0LL : -1LL);
}

#endif
