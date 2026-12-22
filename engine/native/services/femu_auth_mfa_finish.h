#ifndef FEMU_AUTH_MFA_FINISH_H
#define FEMU_AUTH_MFA_FINISH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* An enabled project accepts both profiles. Only the emulator accepts a profile override. */
static inline uint32_t femu_auth_mfa_provider(bool strict, bool extension, bool enabled)
  _ensures(return == (enabled || (extension && !strict) ? 0 : (strict ? 1 : 2)))
{
  if (enabled || (extension && !strict)) return 0U;
  return strict ? 1U : 2U;
}

/* A disabled account takes priority over factor capacity, which precedes the shared session quota. */
static inline uint32_t femu_auth_mfa_limits(bool disabled, size_t factors, size_t max_factors, size_t live, size_t max_live)
  _ensures(return == (disabled ? 1 : (factors >= max_factors ? 2 : (live >= max_live ? 3 : 0))))
{
  if (disabled) return 1U;
  if (factors >= max_factors) return 2U;
  return live >= max_live ? 3U : 0U;
}

/* A missing session is invalid. Expired sessions are removed on the emulator and retained under strict rules. */
static inline uint32_t femu_auth_mfa_expiration(bool present, bool expired, bool strict, bool disabled)
  _ensures(return == (!present ? 1 : (expired ? (strict ? 3 : 2) : (disabled ? 4 : 0))))
{
  if (!present) return 1U;
  if (expired) return strict ? 3U : 2U;
  return disabled ? 4U : 0U;
}

/* A control character takes precedence over the byte limit in both enrollment methods. */
static inline uint32_t femu_auth_mfa_name(bool controls, size_t length, size_t limit)
  _ensures(return == (controls ? 1 : (length > limit ? 2 : 0)))
{
  if (controls) return 1U;
  return length > limit ? 2U : 0U;
}

/* Check the TOTP-specific limit before the total factor budget. Missing arrays contain no factors. */
static inline uint32_t femu_auth_mfa_room(bool totp, size_t count, size_t limit, size_t total, size_t capacity)
  _ensures(return == (totp && count >= limit ? 1 : (total >= capacity ? 2 : 0)))
{
  if (totp && count >= limit) return 1U;
  return total >= capacity ? 2U : 0U;
}

/* A successful token response advances the identifier. Only a production TOTP object receives the extra member. */
static inline uint32_t femu_auth_mfa_enrollment_reply(uint16_t status, bool annotate, size_t length, bool object, uint64_t current, _out uint64_t *next)
  _ensures(return == (status != 200 ? 0 : (annotate && length > 1 && object ? 2 : 1)))
  _ensures((_specint)*next == (status != 200 ? (_specint)current : (current == 18446744073709551615 ? 0 : (_specint)current + 1)))
{
  *next = current;
  if (status != 200U) return 0U;
  *next = current == UINT64_MAX ? 0U : current + 1U;
  return annotate && length > 1U && object ? 2U : 1U;
}

/* The enrollment requires the owner's UID. A sign-in also binds the pending credential and factor identifier. */
static inline uint32_t femu_auth_mfa_binding(bool enroll, bool purpose, bool uid, bool same_user, bool pending, bool factor, bool same_pending)
  _ensures(return == (!purpose || !uid ? 1 : (enroll ? (same_user ? 0 : 1) :
                      (!pending || !factor ? 1 : (same_pending ? 0 : 2)))))
{
  if (!purpose || !uid) return 1U;
  if (enroll) return same_user ? 0U : 1U;
  if (!pending || !factor) return 1U;
  return same_pending ? 0U : 2U;
}

/* Withdrawal distinguishes a missing identifier, a failed rebuild and an absent enrollment. */
static inline uint32_t femu_auth_mfa_withdraw(bool supplied, bool rebuilt, bool dropped)
  _ensures(return == (!supplied ? 1 : (!rebuilt ? 2 : (!dropped ? 3 : 0))))
{
  if (!supplied) return 1U;
  if (!rebuilt) return 2U;
  return dropped ? 0U : 3U;
}

#endif
