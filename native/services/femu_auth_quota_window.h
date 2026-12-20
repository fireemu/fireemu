#ifndef FEMU_AUTH_QUOTA_WINDOW_H
#define FEMU_AUTH_QUOTA_WINDOW_H

#include "femu_clock.h"

#define FEMU_AUTH_QUOTA_NS(t) ((_specint)t.hi * 18446744073709551616 + t.lo)

/* Temporary quotas apply on [start, start + duration). A nonpositive duration or an overflowing endpoint disables the override. */
static inline bool auth_quota_temp_active(bool configured, femu_i128_t start, femu_i128_t duration, femu_i128_t now)
  _ensures(return == (configured && FEMU_AUTH_QUOTA_NS(duration) > 0 &&
                      FEMU_AUTH_QUOTA_NS(start) + FEMU_AUTH_QUOTA_NS(duration) <= 170141183460469231731687303715884105727 &&
                      FEMU_AUTH_QUOTA_NS(now) >= FEMU_AUTH_QUOTA_NS(start) &&
                      FEMU_AUTH_QUOTA_NS(now) < FEMU_AUTH_QUOTA_NS(start) + FEMU_AUTH_QUOTA_NS(duration)))
{
  if (!configured || duration.hi < 0 || (duration.hi == 0 && duration.lo == 0U)) return false;
  femu_i128_t end = {0, 0U};
  if (!femu_i128_checked_add(start, duration, &end)) return false;
  return femu_i128_cmp(now, start) >= 0 && femu_i128_cmp(now, end) < 0;
}

#undef FEMU_AUTH_QUOTA_NS

#endif
