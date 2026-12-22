#ifndef FEMU_FS_CATALOG_CLOCK_H
#define FEMU_FS_CATALOG_CLOCK_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"
#include "femu_clock.h"
#include "femu_fs_admin_scalar.h"

/* PAL group: femu_fs_catalog_clock */

#define FEMU_FS_CATALOG_INSTANT(h, l) ((_specint)h * 18446744073709551616 + (_specint)l)
#define FEMU_FS_CATALOG_MIN (-170141183460469231731687303715884105728)
#define FEMU_FS_CATALOG_MAX 170141183460469231731687303715884105727

/* Add a retention or operation offset in nanoseconds. Clamp only at the two endpoints of the signed 128-bit clock. */
static inline femu_i128_t fsa_add_ns(femu_i128_t instant, int64_t delta)
  _ensures(FEMU_FS_CATALOG_INSTANT(instant.hi, instant.lo) + (_specint)delta < FEMU_FS_CATALOG_MIN ==>
           FEMU_FS_CATALOG_INSTANT(return.hi, return.lo) == FEMU_FS_CATALOG_MIN)
  _ensures(FEMU_FS_CATALOG_INSTANT(instant.hi, instant.lo) + (_specint)delta > FEMU_FS_CATALOG_MAX ==>
           FEMU_FS_CATALOG_INSTANT(return.hi, return.lo) == FEMU_FS_CATALOG_MAX)
  _ensures((FEMU_FS_CATALOG_MIN <= FEMU_FS_CATALOG_INSTANT(instant.hi, instant.lo) + (_specint)delta &&
            FEMU_FS_CATALOG_INSTANT(instant.hi, instant.lo) + (_specint)delta <= FEMU_FS_CATALOG_MAX) ==>
           FEMU_FS_CATALOG_INSTANT(return.hi, return.lo) == FEMU_FS_CATALOG_INSTANT(instant.hi, instant.lo) + (_specint)delta)
{
  int64_t high = instant.hi;
  uint64_t low = instant.lo;
  if (delta >= 0) {
    uint64_t amount = (uint64_t)delta;
    if (amount <= UINT64_MAX - low) return (femu_i128_t){high, low + amount};
    if (high == INT64_MAX) return (femu_i128_t){INT64_MAX, UINT64_MAX};
    return (femu_i128_t){high + 1, amount - (UINT64_MAX - low) - 1U};
  }
  uint64_t magnitude = (uint64_t)(-(delta + 1)) + 1U;
  if (magnitude <= low) return (femu_i128_t){high, low - magnitude};
  if (high == INT64_MIN) return (femu_i128_t){INT64_MIN, 0U};
  return (femu_i128_t){high - 1, UINT64_MAX - (magnitude - low - 1U)};
}

/* Compare an elapsed interval without subtracting two signed instants that can lie at opposite ends of the clock. */
static inline bool femu_fs_catalog_elapsed(int64_t high, uint64_t low, int64_t start_high, uint64_t start_low, uint64_t span)
  _ensures(return == (FEMU_FS_CATALOG_INSTANT(high, low) - FEMU_FS_CATALOG_INSTANT(start_high, start_low) >= (_specint)span))
{
  if (high < start_high) return false;
  if (high == start_high) return low >= start_low && low - start_low >= span;
  if (high - 1 > start_high || low >= start_low) return true;
  return span <= UINT64_MAX - (start_low - low) + 1U;
}

/* An index build completes on either clock. A field that never started a build is already ready. */
static inline bool femu_fs_catalog_ready(femu_i128_t start, uint64_t mono, femu_i128_t now, uint64_t current, bool field)
  _ensures(return == ((field && mono == 0) || current < mono || (_specint)current - (_specint)mono >= 1500000000 ||
                      FEMU_FS_CATALOG_INSTANT(now.hi, now.lo) - FEMU_FS_CATALOG_INSTANT(start.hi, start.lo) >= 1500000000))
{
  return (field && !mono) || femu_fs_span_over(current, mono, 1500000000U) ||
         femu_fs_catalog_elapsed(now.hi, now.lo, start.hi, start.lo, 1500000000U);
}

/* Preserve the monotonic clock's uint64_t nanosecond representation, including its defined wraparound. */
static inline uint64_t femu_fs_catalog_mono(uint64_t seconds, uint64_t nanos)
  _ensures((_specint)return == ((_specint)seconds * 1000000000 + (_specint)nanos) % 18446744073709551616)
{
  return seconds * 1000000000ULL + nanos;
}

/* Select the later of creation and the retention window. Tombstones always use their deletion time. */
static inline uint32_t femu_fs_catalog_earliest(bool deleted, int64_t create_hi, uint64_t create_lo, int64_t window_hi, uint64_t window_lo)
  _ensures(return == (deleted ? 2 : FEMU_FS_CATALOG_INSTANT(create_hi, create_lo) > FEMU_FS_CATALOG_INSTANT(window_hi, window_lo) ? 1 : 0))
{
  if (deleted) return 2U;
  return create_hi > window_hi || (create_hi == window_hi && create_lo > window_lo) ? 1U : 0U;
}

/* Repeated access to a catalog keeps the timestamp of its first initialization. */
static inline void femu_fs_catalog_start(bool *started, int64_t *hi, uint64_t *lo, int64_t now_hi, uint64_t now_lo)
  _ensures(*started && *hi == (_old(*started) ? _old(*hi) : now_hi) && *lo == (_old(*started) ? _old(*lo) : now_lo))
{
  if (!*started) {
    *started = true;
    *hi = now_hi;
    *lo = now_lo;
  }
}

#endif
