#ifndef FEMU_PIPELINE_TIME_DECISIONS_H
#define FEMU_PIPELINE_TIME_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Zone names are copied only when the terminating zero fits and no earlier zero truncates the name. */
static inline bool femu_time_zone(_array const uint8_t *name, size_t length, size_t capacity)
  _requires(length <= name._length)
  _ensures(return == (length > 0 && length < capacity && _forall(size_t j, j < length ==> name[j] != 0)))
{
  if (!length || length >= capacity) return false;
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && length <= name._length)
    _invariant(_forall(size_t j, j < i ==> name[j] != 0))
    _decreases(length - i)
  {
    if (!name[i]) return false;
    ++i;
  }
  return true;
}

/* Convert the signed remainder of a clock, weekday or nanosecond computation into its nonnegative representative. */
static inline int64_t femu_time_remainder(int64_t rem, int64_t period)
  _requires(period > 0 && rem > -period && rem < period)
  _ensures(return == (rem < 0 ? rem + period : rem))
  _ensures(return >= 0 && return < period)
{
  return rem < 0 ? rem + period : rem;
}

/* Index of the current quarter, starting at zero. */
static inline uint32_t femu_time_quarter(uint32_t month)
  _requires(month >= 1 && month <= 12)
  _ensures(return <= 3 && return * 3 < month && month <= return * 3 + 3)
{
  return (month - 1U) / 3U;
}

/* Extraction counts whole subsecond units. Truncation keeps their value in nanoseconds. */
static inline uint32_t femu_time_fraction(uint32_t nanos, bool micro, bool extract)
  _ensures(micro ==> return == (extract ? nanos / 1000 : nanos - nanos % 1000))
  _ensures(!micro ==> return == (extract ? nanos / 1000000 : nanos - nanos % 1000000))
  _ensures(return <= nanos)
{
  if (micro) return extract ? nanos / 1000U : nanos - nanos % 1000U;
  return extract ? nanos / 1000000U : nanos - nanos % 1000000U;
}

/* Reject nonexistent and ambiguous local times before validating the UTC timestamp range. */
static inline uint32_t femu_time_utc(int64_t seconds, bool roundtrip, bool distinct, bool other_matches)
  _ensures(return == (!roundtrip || (distinct && other_matches) ? 1 :
                      seconds < -62135596800 || seconds > 253402300799 ? 2 : 0))
{
  if (!roundtrip || (distinct && other_matches)) return 1U;
  return seconds < -62135596800LL || seconds > 253402300799LL ? 2U : 0U;
}

static inline bool femu_time_arguments(bool diff, bool first_timestamp, bool second_timestamp, bool second_string, bool third_string, bool third_long)
  _ensures(return == (first_timestamp && (diff ? second_timestamp && third_string : second_string && third_long)))
{
  if (!first_timestamp) return false;
  return diff ? second_timestamp && third_string : second_string && third_long;
}

/* Microseconds per unit. Zero rejects an unknown unit. */
static inline int64_t femu_time_scale(bool day, bool hour, bool minute, bool second, bool milli, bool micro)
  _ensures(return == (day ? 86400000000 : hour ? 3600000000 : minute ? 60000000 :
                      second ? 1000000 : milli ? 1000 : micro ? 1 : 0))
  _ensures(return >= 0 && return * 1000 <= 86400000000000)
{
  if (day) return 86400000000LL;
  if (hour) return 3600000000LL;
  if (minute) return 60000000;
  if (second) return 1000000;
  if (milli) return 1000;
  return micro ? 1 : 0;
}

#endif
