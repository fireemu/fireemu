#ifndef FEMU_AUTH_BLOCKING_H
#define FEMU_AUTH_BLOCKING_H

#include <stdint.h>
#include <stdbool.h>

#include "pal.h"

/* Returns 1 iff `auth.blockingFunctions.forwardInboundCredentials` is consistent with
 * `auth.forwardInboundCredentials` (`config.rs:797-803`): no individual token may be
 * enabled while global forwarding is false. */
static inline uint8_t femu_auth_blocking_forward_ok(uint8_t global_forward,
                                                    uint8_t id_token,
                                                    uint8_t access_token,
                                                    uint8_t refresh_token)
  _ensures(return == ((global_forward != 0U || (id_token == 0U && access_token == 0U && refresh_token == 0U)) ? 1U : 0U))
{
  if (global_forward != 0U) return 1U;
  if (id_token == 0U && access_token == 0U && refresh_token == 0U) return 1U;
  return 0U;
}

/* Returns 1 iff a single inbound credential token may be forwarded to a blocking Auth function
 * (`functions.rs:6918-6939`): requires global forwarding enabled, the selected function opting in,
 * and (when `has_restrict != 0`) the config restriction allowing that token kind. */
static inline uint8_t femu_auth_blocking_token_allowed(uint8_t global_forward,
                                                       uint8_t fn_wants,
                                                       uint8_t has_restrict,
                                                       uint8_t restrict_allows)
  _ensures(return == ((global_forward != 0U && fn_wants != 0U && (has_restrict == 0U || restrict_allows != 0U)) ? 1U : 0U))
{
  if (global_forward == 0U || fn_wants == 0U) return 0U;
  if (has_restrict != 0U && restrict_allows == 0U) return 0U;
  return 1U;
}

static inline bool femu_auth_default_idp_denied(bool stored, bool enabled_present, bool enabled)
  _ensures(return == (stored && enabled_present && !enabled))
{
  return stored && enabled_present && !enabled;
}

/* The function must opt in even when the API replaces the profile's forwarding policy. */
static inline bool femu_auth_api_token(bool configured, bool allowed, bool wants, bool fallback)
  _ensures(return == (configured ? (allowed && wants) : fallback))
{
  if (configured) return allowed && wants;
  return fallback;
}

static inline bool femu_auth_validate_profile_handler(bool present, bool overridden)
  _ensures(return == (present && !overridden))
{
  return present && !overridden;
}

static inline bool femu_auth_api_target(bool blocking, bool event, bool region, bool name)
  _ensures(return == (blocking && event && region && name))
{
  return blocking && event && region && name;
}

static inline bool femu_auth_token_selected(uint8_t mask, uint8_t bit)
  _ensures(return == ((mask & bit) != 0U))
{
  return (mask & bit) != 0U;
}

static inline bool femu_auth_sms_hook_available(bool strict, bool attached, bool named)
  _ensures(return == (strict && attached && !named))
{
  return strict && attached && !named;
}

#endif
