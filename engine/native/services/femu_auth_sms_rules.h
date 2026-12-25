#ifndef FEMU_AUTH_SMS_RULES_H
#define FEMU_AUTH_SMS_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Both the project MFA state and the SMS provider must permit a phone factor. */
static inline bool auth_sms_factors_enabled(uint32_t state, bool phone)
  _ensures(return == (state != 0 && phone))
{
  return state != 0U && phone;
}

/* A missing, empty or non-string field produces the same missing-code refusal. */
static inline bool femu_auth_sms_supplied(bool session, size_t session_length, bool code, size_t code_length)
  _ensures(return == (session && session_length > 0 && code && code_length > 0))
{
  return session && session_length > 0U && code && code_length > 0U;
}

/* The format and code checks precede expiration, and only a purpose-free session can sign in directly. */
static inline uint32_t femu_auth_sms_signin(bool active, bool code, bool phone, bool equal, bool expired, bool scoped)
  _ensures(return == (!active || !code || !phone || !equal ? 1 : (expired ? 2 : (scoped ? 3 : 0))))
{
  if (!active || !code || !phone || !equal) return 1U;
  if (expired) return 2U;
  return scoped ? 3U : 0U;
}

/* The temporary proof has a nonempty suffix and fits its fixed wire buffer, including the terminator. */
static inline bool femu_auth_temporary_shape(size_t length, size_t prefix, size_t capacity, bool matches, bool controls)
  _ensures(return == (length > prefix && length < capacity && matches && !controls))
{
  return length > prefix && length < capacity && matches && !controls;
}

/* Accept a temporary proof only in its recorded state, before expiry and for the stored phone number. */
static inline bool femu_auth_temporary_valid(bool state, bool timed, bool expired, bool phone, bool matches)
  _ensures(return == (state && timed && !expired && phone && matches))
{
  return state && timed && !expired && phone && matches;
}

/* The suffix is sixteen bytes rendered as 32 lowercase digits, plus one terminator. */
static inline size_t femu_auth_temporary_size(size_t prefix, size_t capacity)
  _ensures((_specint)return == (prefix > 0 && (_specint)prefix + 33 <= (_specint)capacity ? (_specint)prefix + 32 : 0))
  _ensures(return > 0 ==> (return < capacity && (_specint)capacity - (_specint)prefix >= 33))
{
  if (prefix == 0U || prefix >= capacity || capacity - prefix < 33U) return 0U;
  return prefix + 32U;
}

/* Only strict sign-up replies include the nonempty display name. */
static inline bool femu_auth_signup_display(bool strict, size_t length)
  _ensures(return == (strict && length > 0))
{
  return strict && length > 0U;
}

/* Secure Token, Identity Toolkit and the legacy www alias are the only service names used by the caller checks. */
static inline uint32_t femu_auth_service(size_t count, bool secure, bool identity, bool www, bool legacy)
  _ensures(return == (count == 0 ? 0 : (secure ? 1 : (identity || (count >= 2 && www && legacy) ? 2 : 0))))
{
  if (count == 0U) return 0U;
  if (secure) return 1U;
  return identity || (count >= 2U && www && legacy) ? 2U : 0U;
}

/* The API host, v1 or v2, projects and a project segment select the administrative route class. */
static inline bool femu_auth_project_route(size_t count, bool identity, bool v1, bool v2, bool projects)
  _ensures(return == (count >= 4 && identity && (v1 || v2) && projects))
{
  return count >= 4U && identity && (v1 || v2) && projects;
}

#endif
