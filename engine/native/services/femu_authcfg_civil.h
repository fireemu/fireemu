#ifndef FEMU_AUTHCFG_CIVIL_H
#define FEMU_AUTHCFG_CIVIL_H

#include <stdint.h>
#include "pal.h"

/* Euclidean division by the number of seconds in a day, including INT64_MIN. */
static inline int64_t femu_authcfg_days(int64_t seconds, _out int64_t *rest)
  _ensures(0 <= *rest && *rest < 86400)
  _ensures((_specint)return * 86400 + (_specint)*rest == (_specint)seconds)
  _ensures(-106751991167301 <= return && return <= 106751991167300)
{
  if (seconds >= 0) {
    *rest = seconds % 86400;
    return seconds / 86400;
  }
  int64_t before = -1 - seconds;
  *rest = 86399 - before % 86400;
  return -1 - before / 86400;
}

/* March-based Gregorian eras of 400 years, measured from the Unix epoch. */
static inline int64_t femu_authcfg_era(int64_t days, _out uint32_t *ordinal)
  _requires(-106751991167301 <= days && days <= 106751991167300)
  _ensures(*ordinal < 146097 && -730692557 <= return && return <= 730692566)
  _ensures((_specint)return * 146097 + (_specint)*ordinal == (_specint)days + 719468)
{
  int64_t z = days + 719468;
  if (z >= 0) {
    *ordinal = (uint32_t)(z % 146097);
    return z / 146097;
  }
  int64_t before = -1 - z;
  *ordinal = (uint32_t)(146096 - before % 146097);
  return -1 - before / 146097;
}

/* Leap-day corrections at four years, each century, and the last day of an era. */
static inline uint32_t femu_authcfg_year_of_era(uint32_t ordinal, _out uint32_t *day_of_year)
  _requires(ordinal < 146097)
  _ensures(return == (ordinal - ordinal / 1460 + ordinal / 36524 - ordinal / 146096) / 365)
  _ensures(return < 400 && *day_of_year <= 365)
  _ensures((_specint)*day_of_year + 365 * (_specint)return + return / 4 - return / 100 == (_specint)ordinal)
{
  uint32_t year = (ordinal - ordinal / 1460U + ordinal / 36524U - ordinal / 146096U) / 365U;
  *day_of_year = ordinal - (365U * year + year / 4U - year / 100U);
  return year;
}

/* Convert the March-based year to civil months and advance the civil year in January and February. */
static inline int64_t femu_authcfg_calendar_date(int64_t era, uint32_t year, uint32_t ordinal, _out uint64_t *month, _out uint64_t *day)
  _requires(-730692557 <= era && era <= 730692566 && year < 400 && ordinal <= 365)
  _ensures(1 <= *month && *month <= 12 && 1 <= *day && *day <= 31)
  _ensures(*month == ((5 * ordinal + 2) / 153 < 10 ? (5 * ordinal + 2) / 153 + 3 : (5 * ordinal + 2) / 153 - 9))
  _ensures(*day == ordinal - (153 * ((5 * ordinal + 2) / 153) + 2) / 5 + 1)
  _ensures((_specint)return == (_specint)era * 400 + (_specint)year + (*month <= 2 ? 1 : 0))
{
  uint32_t march_month = (5U * ordinal + 2U) / 153U;
  *day = ordinal - (153U * march_month + 2U) / 5U + 1U;
  *month = march_month < 10U ? march_month + 3U : march_month - 9U;
  int64_t civil_year = era * 400 + (int64_t)year;
  return civil_year + (*month <= 2U ? 1 : 0);
}

#endif
