#ifndef FEMU_AUTH_QUOTA_H
#define FEMU_AUTH_QUOTA_H

#include <stdint.h>

#include "pal.h"

/* `auth.quotaSimulation.defaultQuotaPerHour` upper bound (`config.rs:956`: `0..=1_000_000`). */
static inline uint8_t femu_auth_quota_per_hour_ok(uint64_t v)
    /*@ requires true;
        ensures result == (v <= 1000000 ? 1 : 0);
    @*/
{
  return v <= 1000000ULL ? 1U : 0U;
}

/* `auth.quotaSimulation.maxTrackedBuckets` bounds (`config.rs:965`: `1..=65_536`). */
static inline uint8_t femu_auth_quota_buckets_ok(uint64_t v)
    /*@ requires true;
        ensures result == ((v >= 1 && v <= 65536) ? 1 : 0);
    @*/
{
  return (v >= 1ULL && v <= 65536ULL) ? 1U : 0U;
}

/* Returns 1 iff appending decimal digit `d` (`0..=9`) to `acc` fits in signed 64-bit (`<= INT64_MAX`). */
static inline uint8_t femu_auth_quota_int64_digit_ok(uint64_t acc, uint64_t d)
    /*@ requires d <= 9;
        ensures result == ((acc <= (9223372036854775807 - d) / 10) ? 1 : 0);
    @*/
{
  return acc <= (9223372036854775807ULL - d) / 10ULL ? 1U : 0U;
}

/* Returns 1 iff `secs * 1_000_000_000 + nanos` fits in signed 128-bit (`<= 2^127 - 1`) for the
 * high/low 64-bit limbs of a non-negative 128-bit second count (`secs_hi`, `secs_lo`) and
 * `nanos < 1_000_000_000`. Maximum valid `(secs_hi, secs_lo)` is `(9223372036ULL, 15767830570574293539ULL)`
 * with `nanos <= 884105727` (since `divmod(2^127 - 1, 10^9) = (9223372036 * 2^64 + 15767830570574293539, 884105727)`). */
static inline uint8_t femu_auth_quota_duration_fits_i128(uint64_t secs_hi, uint64_t secs_lo, uint32_t nanos)
    /*@ requires nanos < 1000000000;
        ensures result == ((secs_hi < 9223372036 ||
                           (secs_hi == 9223372036 && secs_lo < 15767830570574293539) ||
                           (secs_hi == 9223372036 && secs_lo == 15767830570574293539 && nanos <= 884105727)) ? 1 : 0);
    @*/
{
  if (secs_hi < 9223372036ULL) return 1U;
  if (secs_hi > 9223372036ULL) return 0U;
  if (secs_lo < 15767830570574293539ULL) return 1U;
  if (secs_lo > 15767830570574293539ULL) return 0U;
  return nanos <= 884105727U ? 1U : 0U;
}

#endif
