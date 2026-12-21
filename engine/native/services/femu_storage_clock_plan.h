#ifndef FEMU_STORAGE_CLOCK_PLAN_H
#define FEMU_STORAGE_CLOCK_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_ST_NANOS(hi, lo) ((_specint)hi * 4294967296ULL * 4294967296ULL + (_specint)lo)

/* The quotient and remainder of 2^64 by one billion are 18446744073 and 709551616. The high limb bound keeps every intermediate in uint64_t. */
static inline int64_t femu_storage_whole_seconds(uint64_t high, uint64_t low)
  _requires(high < 500000000)
  _ensures(return >= 0)
  _ensures((_specint)return * 1000000000 <= FEMU_ST_NANOS(high, low))
  _ensures(FEMU_ST_NANOS(high, low) < ((_specint)return + 1) * 1000000000)
{
  uint64_t carry = (high * 709551616ULL + low % 1000000000ULL) / 1000000000ULL;
  uint64_t seconds = high * 18446744073ULL + low / 1000000000ULL + carry;
  return (int64_t)seconds;
}

/* Floor a signed nanosecond instant to seconds and saturate at the int64_t endpoints. For negative n, floor(n/d) = -1 - floor((-1-n)/d). */
static inline int64_t femu_storage_unix_seconds(int64_t high, uint64_t low)
  _ensures(high >= 500000000 ==> return == 9223372036854775807LL)
  _ensures(high < -500000000 ==> return == -9223372036854775807LL - 1)
  _ensures(high >= -500000000 && high < 500000000 ==> (_specint)return * 1000000000 <= FEMU_ST_NANOS(high, low))
  _ensures(high >= -500000000 && high < 500000000 ==> FEMU_ST_NANOS(high, low) < ((_specint)return + 1) * 1000000000)
{
  if (high >= 500000000LL) return 9223372036854775807LL;
  if (high < -500000000LL) return -9223372036854775807LL - 1LL;
  if (high >= 0) return femu_storage_whole_seconds((uint64_t)high, low);
  int64_t complement = femu_storage_whole_seconds((uint64_t)(-1LL - high), 18446744073709551615ULL - low);
  return -1LL - complement;
}

#undef FEMU_ST_NANOS

/* The wall-clock hook passes a truncated second and an unsigned subsecond field. Preserve its earlier uint32_t conversion even for a negative test clock. */
static inline int64_t femu_storage_wall_parts(int64_t nanos, _out uint32_t *fraction)
  _ensures(nanos >= 0 ==> (*fraction < 1000000000 && (_specint)return * 1000000000 + *fraction == nanos))
  _ensures(nanos < 0 ==> (*fraction == 0 || *fraction > 3294967296ULL))
  _ensures(nanos < 0 ==> (_specint)return * 1000000000 + *fraction - (*fraction == 0 ? 0 : 4294967296ULL) == nanos)
{
  if (nanos >= 0) {
    uint64_t n = (uint64_t)nanos;
    *fraction = (uint32_t)(n % 1000000000ULL);
    return (int64_t)(n / 1000000000ULL);
  }
  uint64_t magnitude = (uint64_t)(-1LL - nanos) + 1ULL;
  uint64_t rem = magnitude % 1000000000ULL;
  *fraction = rem == 0ULL ? 0U : (uint32_t)(4294967296ULL - rem);
  return -(int64_t)(magnitude / 1000000000ULL);
}

/* Only expired forms and rejected signed URLs may consult the wall clock. */
static inline bool femu_storage_clock_recheck(bool form, uint32_t status, bool caller_clock)
  _ensures(return == (!caller_clock && (form ? status == 3 : status == 2 || status == 3)))
{
  if (caller_clock) return false;
  if (form) return status == 3U;
  return status == 2U || status == 3U;
}

/* A successful fallback admits the request (1). On a second rejection, only a time-dependent refusal gets a clock note (2). */
static inline uint32_t femu_storage_clock_result(bool form, bool valid, bool expired, bool future)
  _ensures(return == (valid ? 1 : form || expired || future ? 2 : 0))
{
  if (valid) return 1U;
  return form || expired || future ? 2U : 0U;
}

#endif
