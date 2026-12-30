#ifndef FEMU_CEL_TIMESTAMP_H
#define FEMU_CEL_TIMESTAMP_H

#include <stdbool.h>
#include <stdint.h>
#include "femu_cel_text.h"

#define CEL_NS_PER_DAY 86400000000000ULL

/* Consume one base-65536 digit. The largest partial dividend is 86400000000000 * 65536 - 1, which fits in a 64-bit word. */
static inline uint64_t femu_cel_day_digit(uint64_t rem, uint64_t digit, _out uint64_t *next)
  _requires(rem < CEL_NS_PER_DAY && digit < 65536)
  _ensures(return < 65536 && *next < CEL_NS_PER_DAY)
  _ensures((_specint)rem * 65536 + digit == (_specint)return * CEL_NS_PER_DAY + *next)
{
  uint64_t part = rem * 65536U + digit;
  *next = part % CEL_NS_PER_DAY;
  return part / CEL_NS_PER_DAY;
}

#define CEL_NS_VALUE(hi, lo) ((_specint)hi * 18446744073709551616 + (_specint)lo)

/* Divide a signed 128-bit timestamp into whole UTC days and the nonnegative nanoseconds of the day. Calendar methods use day zero if the quotient does not fit an int64_t. */
static inline bool split_timestamp_utc(int64_t hi, uint64_t lo, _out int64_t *days, _out uint64_t *within)
  _ensures(return == (-43200000000000 <= hi && hi < 43200000000000))
  _ensures(*within < CEL_NS_PER_DAY)
  _ensures(return ==> CEL_NS_VALUE(hi, lo) == (_specint)*days * CEL_NS_PER_DAY + *within)
  _ensures(!return ==> *days == 0 && *within == CEL_NS_VALUE(hi, lo) % CEL_NS_PER_DAY)
{
  /* Ordinary timestamps fit in a single unsigned word or its complement. */
  if (hi == 0 || hi == -1) {
    uint64_t magnitude = hi == 0 ? lo : UINT64_MAX - lo;
    int64_t seconds = (int64_t)(magnitude / 1000000000U);
    uint64_t fraction = magnitude % 1000000000U;
    if (hi == -1) {
      seconds = -1LL - seconds;
      fraction = 999999999U - fraction;
    }
    int64_t sod = 0;
    *days = femu_cel_day_split(seconds, &sod);
    *within = (uint64_t)sod * 1000000000U + fraction;
    return true;
  }
  int64_t reduced = hi % 86400000000000LL;
  if (reduced < 0) reduced += 86400000000000LL;
  uint64_t high = (uint64_t)reduced;
  uint64_t a = 0U, b = 0U, c = 0U, r = 0U;
  uint64_t q0 = femu_cel_day_digit(high, lo / 281474976710656ULL, &a);
  uint64_t q1 = femu_cel_day_digit(a, lo / 4294967296ULL % 65536U, &b);
  uint64_t q2 = femu_cel_day_digit(b, lo / 65536U % 65536U, &c);
  uint64_t q3 = femu_cel_day_digit(c, lo % 65536U, &r);
  uint64_t q = ((q0 * 65536U + q1) * 65536U + q2) * 65536U + q3;
  _assert(CEL_NS_VALUE(high, lo) == (_specint)q * CEL_NS_PER_DAY + r);
  *within = r;
  if (hi < -43200000000000LL || hi >= 43200000000000LL) {
    *days = 0;
    return false;
  }
  if (q <= 9223372036854775807ULL) {
    *days = (int64_t)q;
  } else {
    *days = (int64_t)(q - 9223372036854775808ULL) - 9223372036854775807LL - 1LL;
  }
  return true;
}

#define CEL_EPOCH_UNITS(days, within, millis) ((millis) ? ((_specint)days * 86400000 + (within) / 1000000) : ((_specint)days * 86400 + (within) / 1000000000))

/* Whole duration seconds or timestamp milliseconds. Either overflow maps to INT64_MAX. */
static inline int64_t femu_cel_epoch_units(bool valid_days, int64_t days, uint64_t within, bool millis)
  _requires(within < CEL_NS_PER_DAY)
  _ensures(return == (!valid_days || CEL_EPOCH_UNITS(days, within, millis) < -9223372036854775808 ||
                      CEL_EPOCH_UNITS(days, within, millis) > 9223372036854775807 ? 9223372036854775807 : CEL_EPOCH_UNITS(days, within, millis)))
{
  if (!valid_days) return INT64_MAX;
  if (millis) {
    int64_t tail = (int64_t)(within / 1000000U);
    if (days < -106751991168LL || days > 106751991167LL) return INT64_MAX;
    if (days == -106751991168LL) {
      if (tail < 60424192) return INT64_MAX;
      return INT64_MIN + (tail - 60424192);
    }
    if (days == 106751991167LL && tail > 25975807) return INT64_MAX;
    return days * 86400000LL + tail;
  }
  int64_t tail = (int64_t)(within / 1000000000U);
  if (days < -106751991167301LL || days > 106751991167300LL) return INT64_MAX;
  if (days == -106751991167301LL) {
    if (tail < 30592) return INT64_MAX;
    return INT64_MIN + (tail - 30592);
  }
  if (days == 106751991167300LL && tail > 55807) return INT64_MAX;
  return days * 86400LL + tail;
}

/* UTC days contain a whole number of minutes, even before the epoch. */
static inline int64_t femu_cel_calendar_second(uint64_t within)
  _requires(within < CEL_NS_PER_DAY)
  _ensures(0 <= return && return < 60)
  _ensures(return == within / 1000000000 % 60)
{
  return (int64_t)(within / 1000000000U % 60U);
}

#define CEL_DURATION_SECONDS(days, within, negative) ((_specint)days * 86400 + ((_specint)within + (negative ? 999999999 : 0)) / 1000000000)

/* Keep the original sign even when the day count overflowed. Only durations truncate toward zero. */
static inline int64_t femu_cel_time_parts(bool duration, bool negative, bool valid_days, int64_t days,
                                          uint64_t within, _out int64_t *nanos)
  _requires(within < CEL_NS_PER_DAY)
  _requires(negative ==> days <= 0)
  _ensures(!duration ==> return == within / 1000000000 % 60 && *nanos == within % 1000000000)
  _ensures(duration ==> *nanos == (_specint)days * CEL_NS_PER_DAY + within - CEL_DURATION_SECONDS(days, within, negative) * 1000000000)
  _ensures(duration ==> return == (!valid_days || CEL_DURATION_SECONDS(days, within, negative) < -9223372036854775808 ||
            CEL_DURATION_SECONDS(days, within, negative) > 9223372036854775807 ? 9223372036854775807 : CEL_DURATION_SECONDS(days, within, negative)))
{
  int64_t fraction = (int64_t)(within % 1000000000U);
  *nanos = fraction;
  if (!duration) return femu_cel_calendar_second(within);
  if (negative && fraction != 0) {
    *nanos = fraction - 1000000000LL;
    /* Round before narrowing so INT64_MIN seconds minus a fraction still fits. */
    within += 1000000000U - (uint64_t)fraction;
    if (within == CEL_NS_PER_DAY) {
      within = 0U;
      days += 1;
    }
  }
  return femu_cel_epoch_units(valid_days, days, within, false);
}

#undef CEL_DURATION_SECONDS

/* The Gregorian calendar repeats every 400 years. Reduce to the cycle beginning in 1970 before calling the bounded civil calendar routines. */
static inline int64_t femu_cel_calendar_shift(int64_t days, _out int64_t *day_in_cycle)
  _ensures(0 <= *day_in_cycle && *day_in_cycle < 146097)
  _ensures((_specint)days * 400 == (_specint)return * 146097 + (_specint)*day_in_cycle * 400)
  _ensures(-25252734927766800 <= return && return <= 25252734927766800)
{
  if (days >= 0) {
    *day_in_cycle = days % 146097LL;
    return (days / 146097LL) * 400LL;
  }
  int64_t before = -1LL - days;
  *day_in_cycle = 146096LL - before % 146097LL;
  return (-1LL - before / 146097LL) * 400LL;
}

#undef CEL_EPOCH_UNITS
#undef CEL_NS_VALUE
#undef CEL_NS_PER_DAY
#endif
