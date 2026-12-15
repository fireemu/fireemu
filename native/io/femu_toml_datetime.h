#ifndef FEMU_TOML_DATETIME_H
#define FEMU_TOML_DATETIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Append one of the first nine fractional digits, padding missing digits with zero. */
static inline uint32_t femu_toml_fraction_step(uint32_t prefix, uint32_t digit)
  _requires(prefix <= 99999999U && digit <= 9U)
  _ensures(return == prefix * 10U + digit && return <= 999999999U)
{
  return prefix * 10U + digit;
}

/* Gregorian leap years, as toml_datetime checks local and offset dates. */
static inline bool femu_toml_leap_year(uint32_t year)
  _requires(year <= 9999U)
  _ensures(return == ((year % 4U == 0U && year % 100U != 0U) || year % 400U == 0U))
{
  return (year % 4U == 0U && year % 100U != 0U) || year % 400U == 0U;
}

/* The last valid day of `month` (1..12) in `year`. */
static inline uint32_t femu_toml_month_days(uint32_t year, uint32_t month)
  _requires(year <= 9999U && 1U <= month && month <= 12U)
  _ensures(28U <= return && return <= 31U)
  _ensures(month == 2U ==> return == (((year % 4U == 0U && year % 100U != 0U) || year % 400U == 0U) ? 29U : 28U))
  _ensures((month == 4U || month == 6U || month == 9U || month == 11U) ==> return == 30U)
  _ensures((month == 1U || month == 3U || month == 5U || month == 7U || month == 8U || month == 10U || month == 12U) ==> return == 31U)
{
  if (month == 2U) return femu_toml_leap_year(year) ? 29U : 28U;
  if (month == 4U || month == 6U || month == 9U || month == 11U) return 30U;
  return 31U;
}

/* Whether `s[at..at+n)` are all ASCII digits. */
static inline bool femu_toml_digit_run(_array const uint8_t *s, size_t len, size_t at, size_t n)
  _requires(s._length == len)
  _ensures(return ==> (at <= len && n <= len - at))
{
  if (at > len || n > len - at) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(s._length == len && at <= len && n <= len - at && i <= n)
  {
    uint8_t ch = s[at + i];
    if (ch < 48U || ch > 57U) return false;
    i = i + 1U;
  }
  return true;
}

#endif
