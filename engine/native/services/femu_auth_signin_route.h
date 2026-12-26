#ifndef FEMU_AUTH_SIGNIN_ROUTE_H
#define FEMU_AUTH_SIGNIN_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Convert the three bytes in network order to a six-digit decimal display value. */
static inline uint32_t femu_auth_sms_number(uint8_t high, uint8_t middle, uint8_t low)
  _ensures(100000 <= return && return < 1000000)
  _ensures((_specint)return == 100000 + (((_specint)high * 65536 + (_specint)middle * 256 + (_specint)low) % 900000))
{
  uint32_t value = (uint32_t)high * 65536U + (uint32_t)middle * 256U + (uint32_t)low;
  return 100000U + value % 900000U;
}

/* A plain verification message has no purpose fields. Pending sign-in details are nested under a named purpose. */
static inline uint32_t femu_auth_sms_purpose(bool named, bool pending)
  _ensures(return == (!named ? 0 : (pending ? 2 : 1)))
{
  if (!named) return 0U;
  return pending ? 2U : 1U;
}

/* Old fixtures may omit state and creation time. A supplied state must be active and a supplied time must be live. */
static inline bool femu_auth_sms_active(bool state_present, int64_t state, bool timed, bool expired)
  _ensures(return == ((!state_present || state == 1) && (!timed || !expired)))
{
  return (!state_present || state == 1) && (!timed || !expired);
}

/* A malformed stored record reports a session error before comparing the submitted code. */
static inline uint32_t femu_auth_sms_result(bool expected, bool phone, bool equal)
  _ensures(return == (!expected || !phone ? 1 : (!equal ? 2 : 0)))
{
  if (!expected || !phone) return 1U;
  return equal ? 0U : 2U;
}

/* Disabled phone and password providers have distinct diagnostics. */
static inline uint32_t femu_auth_method_denial(bool phone_enabled, bool email_enabled, bool phone, bool password)
  _ensures(return == (!phone_enabled && phone ? 1 : (!email_enabled && password ? 2 : 0)))
{
  if (!phone_enabled && phone) return 1U;
  return !email_enabled && password ? 2U : 0U;
}

/* Linking an existing account is exempt from the two sign-up checks. */
static inline uint32_t femu_auth_signup_denial(bool signup, bool email, bool password, bool linking, bool anonymous, bool enabled)
  _ensures(return == (signup && !email && !password && !linking && !anonymous ? 2 :
                      (signup && password && !linking && !enabled ? 1 : 0)))
{
  if (!signup || linking) return 0U;
  if (!email && !password && !anonymous) return 2U;
  return password && !enabled ? 1U : 0U;
}

/* Password resets do not depend on email-link support. Both sending and redeeming sign-in links do. */
static inline bool femu_auth_link_denial(bool send, bool reset, bool redeem, bool signin, bool enabled, bool required)
  _ensures(return == (!(send && reset) && (redeem || (send && signin)) && (!enabled || required)))
{
  if (send && reset) return false;
  if (enabled && !required) return false;
  return redeem || (send && signin);
}

/* A custom token uses its own UID even when an ID token is supplied. Phone and email links can create only new sign-ins. */
static inline uint32_t femu_auth_signup_route(bool signup, bool custom, bool linked, bool email, bool phone)
  _ensures(return == (signup ? (linked ? 0 : 1) : (custom ? 2 : (linked ? 0 : (email ? 3 : (phone ? 4 : 0))))))
{
  if (signup) return linked ? 0U : 1U;
  if (custom) return 2U;
  if (linked) return 0U;
  if (email) return 3U;
  return phone ? 4U : 0U;
}

/* A signed assertion inherits verification from the matching account. Only scoped replies name a tenant. */
static inline bool femu_auth_idp_answer(size_t tenant_len, bool same_email, bool stored, bool asserted, _out bool *verified)
  _ensures(return == (tenant_len > 0))
  _ensures(*verified == (same_email ? stored : asserted))
{
  *verified = same_email ? stored : asserted;
  return tenant_len > 0U;
}

/* A tenant takes over provider checks. Disabled user signup still applies to all end users. */
static inline bool femu_auth_guard_scope(bool user, bool tenant, size_t length, bool disabled, _out bool *provider)
  _ensures(*provider == (user && (!tenant || length == 0)))
  _ensures(return == (user && disabled))
{
  *provider = user && (!tenant || length == 0U);
  return user && disabled;
}

/* Strict projects with signup disabled check phone issuance for end users and email links for administrators. */
static inline uint32_t femu_auth_guard_lookup(bool strict, bool disabled, bool linked, bool user, bool phone, bool email)
  _ensures(return == (!strict || !disabled || linked ? 0 : (user && phone ? 1 : (!user && email ? 2 : 0))))
{
  if (!strict || !disabled || linked) return 0U;
  if (user) return phone ? 1U : 0U;
  return email ? 2U : 0U;
}

#endif
