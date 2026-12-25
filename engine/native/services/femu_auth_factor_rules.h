#ifndef FEMU_AUTH_FACTOR_RULES_H
#define FEMU_AUTH_FACTOR_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A missing or zero period uses the default and never produces a zero divisor. */
static inline int64_t auth_totp_period_secs(uint32_t configured)
  _ensures(return > 0 && (_specint)return == (configured == 0 ? 30 : (_specint)configured))
{
  return configured == 0U ? 30LL : (int64_t)configured;
}

static inline uint32_t auth_totp_digits_count(uint8_t configured)
  _ensures(return >= 6 && return == (configured >= 6 ? configured : 6))
{
  return configured >= 6U ? (uint32_t)configured : 6U;
}

static inline int64_t auth_totp_ttl_secs(int64_t configured)
  _ensures(return > 0 && return == (configured > 0 ? configured : 900))
{
  return configured > 0 ? configured : 900LL;
}

/* An explicit project window overrides the configured profile only when the factor is enabled. */
static inline uint32_t femu_auth_factor_window(bool enabled, uint8_t project, bool configured, uint8_t profile)
  _ensures(return == (enabled && project != 255 ? project : (configured ? profile : 1)))
  _ensures(return <= 255)
{
  if (enabled && project != 255U) return (uint32_t)project;
  return configured ? (uint32_t)profile : 1U;
}

/* Form a closed interval containing the current step, clamping both ends to the unsigned domain. */
static inline void femu_auth_factor_interval(uint64_t current, uint32_t width, _out uint64_t *low, _out uint64_t *high)
  _ensures(*low <= current && current <= *high)
  _ensures((_specint)*low == ((_specint)current < (_specint)width ? 0 : (_specint)current - (_specint)width))
  _ensures((_specint)*high == ((_specint)current + (_specint)width > 18446744073709551615 ?
                              18446744073709551615 : (_specint)current + (_specint)width))
{
  uint64_t radius = (uint64_t)width;
  *low = current < radius ? 0U : current - radius;
  *high = current > UINT64_MAX - radius ? UINT64_MAX : current + radius;
}

/* A matching step at or below the stored high-water mark is a replay. */
static inline uint32_t femu_auth_factor_match(bool equal, bool used, uint64_t step, uint64_t last)
  _ensures(return == (!equal ? 0 : (used && step <= last ? 1 : 2)))
  _ensures((return == 2) == (equal && (!used || step > last)))
{
  if (!equal) return 0U;
  return used && step <= last ? 1U : 2U;
}

/* Only a nonnegative integral last step can be compared in the unsigned domain. */
static inline bool femu_auth_factor_last(bool integer, int64_t last, _out uint64_t *step)
  _ensures(return == (integer && last >= 0))
  _ensures((_specint)*step == (return ? (_specint)last : 0))
{
  *step = 0U;
  if (!integer || last < 0) return false;
  *step = (uint64_t)last;
  return true;
}

/* Phone presence distinguishes the two enrollment kinds even if their IDs coincide. */
static inline bool femu_auth_factor_kind(bool present, bool equal, bool phone, bool want_phone)
  _ensures(return == (present && equal && phone == want_phone))
{
  return present && equal && phone == want_phone;
}

/* Stored factors remain mandatory in the emulator. With project MFA disabled, only a project TOTP factor still requires a challenge. */
static inline bool femu_auth_factor_required(bool enrolled, bool production, bool enabled, size_t tenant, size_t totp)
  _ensures(return == (enrolled && (!production || enabled || (tenant == 0 && totp > 0))))
{
  return enrolled && (!production || enabled || (tenant == 0U && totp > 0U));
}

#endif
