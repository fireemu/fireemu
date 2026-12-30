#ifndef FEMU_FN_PROFILE_H
#define FEMU_FN_PROFILE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Public URL policy: absent, open or subject to the Cloud Run invoker check. */
static inline uint8_t femu_fn_public_mode(uint32_t kind, bool strict, bool restricted)
  _ensures(return == ((kind != 0 && kind != 1 && (!strict || kind != 8)) ? 0 : (strict && (restricted || kind == 8) ? 2 : 1)))
{
  if (kind != 0U && kind != 1U && (!strict || kind != 8U)) return 0U;
  if (strict && (restricted || kind == 8U)) return 2U;
  return 1U;
}

/* Index of the rejected attribute, with source taking precedence over subject. */
static inline uint8_t femu_fn_refused_filter(bool strict, bool google, bool source, bool subject)
  _ensures(return == (strict && !google ? (source ? 1 : (subject ? 2 : 0)) : 0))
{
  if (!strict || google) return 0U;
  if (source) return 1U;
  return subject ? 2U : 0U;
}

/* The cron parser has already validated separators and step values. */
#define FEMU_FN_MONTH_BYTE(c) (((c) >= 48U && (c) <= 57U) || (c) == 44U || (c) == 47U)
static inline size_t femu_fn_numeric_month_end(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(_forall(size_t k, (k < return) ==> FEMU_FN_MONTH_BYTE(s[k])))
  _ensures(return < len ==> !FEMU_FN_MONTH_BYTE(s[return]))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, (k < i) ==> FEMU_FN_MONTH_BYTE(s[k])))
    _decreases(len - i)
  {
    if (!FEMU_FN_MONTH_BYTE(s[i])) return i;
    i++;
  }
  return len;
}
#undef FEMU_FN_MONTH_BYTE

static inline uint32_t femu_fn_single_end(bool strict, bool numeric, uint32_t step, uint32_t value, uint32_t maximum)
  _ensures(return == (step > 1 && !(strict && numeric) ? maximum : value))
{
  if (strict && numeric) return value;
  return step > 1U ? maximum : value;
}

static inline size_t femu_fn_weekday_length(bool strict, size_t length)
  _ensures(return == (strict || length < 3 ? length : 3))
{
  if (strict || length < 3U) return length;
  return 3U;
}

/* The next occurrence, given the elapsed seconds within this registration-relative period. */
static inline int64_t femu_fn_period_next(int64_t after, int64_t period, int64_t elapsed)
  _requires(after >= -9223372036854776LL && after <= 9223372036854775LL)
  _requires(period > 0 && period <= 9223372036854775LL && elapsed >= 0 && elapsed < period)
  _ensures((_specint)return == (_specint)after + period - elapsed)
  _ensures(return > after)
{
  return after + (period - elapsed);
}

/* Reuse the creation minute and last scheduled time across worker restarts of an unchanged schedule. */
static inline int64_t femu_fn_reload_time(bool same, int64_t previous, int64_t current)
  _ensures(return == (same ? previous : current))
{
  return same ? previous : current;
}

/* Calendar v6 cr13. February admits 29, April/June/September/November admit 30. */
static inline bool femu_fn_impossible_day(uint32_t day, bool numeric_months, bool any_weekday,
                                          bool only_february, bool has_long_month)
  _ensures(return == (numeric_months && any_weekday && !has_long_month &&
                      (day > 30 || (only_february && day > 29))))
{
  if (!numeric_months || !any_weekday || has_long_month) return false;
  if (only_february) return day > 29U;
  return day > 30U;
}
#endif
