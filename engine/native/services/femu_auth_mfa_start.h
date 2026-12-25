#ifndef FEMU_AUTH_MFA_START_H
#define FEMU_AUTH_MFA_START_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only a stored record with a complete reply advances the sequence, with unsigned wrap at the last value. */
static inline bool femu_auth_mfa_published(bool stored, bool finished, uint64_t current, _out uint64_t *next)
  _ensures(return == (stored && finished))
  _ensures((_specint)*next == (!return ? (_specint)current : (current == 18446744073709551615 ? 0 : (_specint)current + 1)))
{
  *next = current;
  if (!stored || !finished) return false;
  *next = current == UINT64_MAX ? 0U : current + 1U;
  return true;
}

/* Enrollment and withdrawal disagree about a missing token. A non-string token is always invalid. */
static inline uint32_t femu_auth_mfa_subject(bool missing, bool text, bool missing_invalid)
  _ensures(return == (missing ? (missing_invalid ? 1 : 2) : (text ? 0 : 1)))
{
  if (missing) return missing_invalid ? 1U : 2U;
  return text ? 0U : 1U;
}

/* Distinguish a failed account load from a successful lookup of an absent account. */
static inline uint32_t femu_auth_mfa_account(bool loaded, bool found)
  _ensures(return == (!loaded ? 1 : (found ? 0 : 2)))
{
  if (!loaded) return 1U;
  return found ? 0U : 2U;
}

/* First factor eligibility and email verification precede optional phone format and uniqueness. */
static inline uint32_t femu_auth_mfa_enroll(bool unsupported, bool require_email, bool verified, bool phone, bool valid, bool enrolled)
  _ensures(return == (unsupported ? 1 : (require_email && !verified ? 2 : (phone && !valid ? 3 : (phone && enrolled ? 4 : 0)))))
{
  if (unsupported) return 1U;
  if (require_email && !verified) return 2U;
  if (phone && !valid) return 3U;
  return phone && enrolled ? 4U : 0U;
}

/* At capacity refuse the request. Otherwise reserve one slot, rebuilding existing enrollment sessions when present. */
static inline uint32_t femu_auth_mfa_reserve(size_t live, size_t limit, bool enrollments)
  _ensures(return == (live >= limit ? 0 : (enrollments ? 2 : 1)))
{
  if (live >= limit) return 0U;
  return enrollments ? 2U : 1U;
}

/* Only an explicitly enabled emulator log may enumerate an account's list of factors. */
static inline bool femu_auth_mfa_log(bool enabled, bool reveal, bool present, bool array)
  _ensures(return == (enabled && reveal && present && array))
{
  return enabled && reveal && present && array;
}

/* Adopt the store fork only after saving the user, consuming any supplied code and producing the response. */
static inline bool femu_auth_mfa_consume(bool saved, size_t key_length, bool removed, bool finished)
  _ensures(return == (saved && (key_length == 0 || removed) && finished))
{
  return saved && (key_length == 0U || removed) && finished;
}

#endif
