#ifndef FEMU_CLOCK_AGE_H
#define FEMU_CLOCK_AGE_H
/* Ages on the virtual clock. A clock set back makes an age negative, which is past no limit. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_clock.h"

/* Whether more than `limit_ns` nanoseconds went by between `from` and `now`. */
static inline bool femu_clock_aged(femu_i128_t from, femu_i128_t now, uint64_t limit_ns)
  _ensures(return == (_Bool)_inline_pulse((FemuClockLimbs.v128 (Int64.v $(now.hi)) (UInt64.v $(now.lo)) -
                                           FemuClockLimbs.v128 (Int64.v $(from.hi)) (UInt64.v $(from.lo))) > UInt64.v $(limit_ns)))
{
  if (femu_i128_cmp(now, from) != 1) return false;
  femu_i128_t age = femu_i128_zero();
  if (!femu_i128_checked_sub(now, from, &age)) return true;
  return age.hi > 0 || age.lo > limit_ns;
}

/* Whether more than `seconds` went by between `from_ms`, in milliseconds since the epoch, and `now`. */
static inline bool femu_clock_millis_aged(int64_t from_ms, femu_i128_t now, uint32_t seconds)
  _ensures(return == (_Bool)_inline_pulse((FemuClockLimbs.v128 (Int64.v $(now.hi)) (UInt64.v $(now.lo)) -
                                           Int64.v $(from_ms) * 1000000) > UInt32.v $(seconds) * 1000000000))
{
  femu_i128_t from = femu_i128_zero();
  (void)femu_i128_from_millis_checked(from_ms, &from);
  return femu_clock_aged(from, now, (uint64_t)seconds * 1000000000ULL);
}

#endif
