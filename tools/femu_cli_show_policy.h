#ifndef FEMU_CLI_SHOW_POLICY_H
#define FEMU_CLI_SHOW_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_EXCHANGE_OFF 0U
#define CLI_EXCHANGE_REGISTERED 1U
#define CLI_EXCHANGE_ANY 2U

static inline uint32_t cli_appcheck_exchange(bool served, bool open, bool functions, _out bool *callables)
  _ensures(return == (!served ? 0 : open ? 2 : 1))
  _ensures(*callables == (served && functions))
  _ensures(return == 0 ==> !*callables)
{
  *callables = served && functions;
  if (!served) return CLI_EXCHANGE_OFF;
  return open ? CLI_EXCHANGE_ANY : CLI_EXCHANGE_REGISTERED;
}

/* Each quoted marker needs twelve bytes and adjacent markers are separated by a comma. */
static inline bool cli_redactions_fit(size_t used, size_t count, size_t limit)
  _ensures(return == ((_specint)used + (count == 0 ? 0 : (_specint)count * 13 - 1) <= (_specint)limit))
{
  if (used > limit) return false;
  if (count == 0U) return true;
  if (limit - used < 12U) return false;
  return count - 1U <= (limit - used - 12U) / 13U;
}

/* Canonical zero is meaningful for a seed or cooldown. Runtime budgets and concurrency use zero for the default. */
static inline uint64_t cli_default_number(bool supplied, uint64_t value, bool zero_unset, uint64_t fallback)
  _ensures(return == (supplied && (!zero_unset || value != 0) ? value : fallback))
{
  if (!supplied || (zero_unset && !value)) return fallback;
  return value;
}

/* Both the bucket and quota tables use the first entry for unknown enum values. */
static inline uint32_t cli_display_index(uint32_t mode, uint32_t count)
  _requires(count > 0)
  _ensures(return == (mode < count ? mode : 0))
  _ensures(return < count)
{
  return mode < count ? mode : 0U;
}

/* The undeclared MFA defaults expose both providers once the state is set. Unknown states use the unset row. */
static inline uint32_t cli_mfa_display(uint32_t state, bool declared, bool sms, bool otp,
                                       _out bool *phone, _out bool *totp)
  _ensures(return == (state <= 3 ? state : 0))
  _ensures(return <= 3)
  _ensures(*phone == (return != 0 && (!declared || sms)))
  _ensures(*totp == (return != 0 && (!declared || otp)))
{
  uint32_t visible = state <= 3U ? state : 0U;
  *phone = visible != 0U && (!declared || sms);
  *totp = visible != 0U && (!declared || otp);
  return visible;
}

#define CLI_TOTP_DISABLED 0U
#define CLI_TOTP_ENABLED 1U
#define CLI_TOTP_MANDATORY 2U

/* The sentinel window and the inherited default both omit adjacentIntervals. */
static inline uint32_t cli_totp_display(bool declared, uint32_t state, uint32_t window, _out uint32_t *intervals)
  _ensures(return == (!declared || state == 1 ? 1 : state == 2 ? 2 : 0))
  _ensures(return <= 2)
  _ensures(*intervals == (declared && window != 255 ? window : 0))
  _ensures((*intervals > 0) == (declared && window > 0 && window != 255))
{
  *intervals = declared && window != 255U ? window : 0U;
  if (!declared || state == 1U) return CLI_TOTP_ENABLED;
  return state == 2U ? CLI_TOTP_MANDATORY : CLI_TOTP_DISABLED;
}

#define CLI_FUNCTION_SOURCE_NONE 0U
#define CLI_FUNCTION_SOURCE_CANONICAL 1U
#define CLI_FUNCTION_SOURCE_FIREBASE 2U
#define CLI_FUNCTION_SOURCE_SHADOWED 3U

static inline uint32_t cli_function_origin(bool canonical, bool firebase, bool has_source)
  _ensures(return == (firebase && has_source ? (canonical ? 3 : 2) : canonical ? 1 : 0))
  _ensures((return >= 2) == (firebase && has_source))
  _ensures((return == 3) == (canonical && firebase && has_source))
{
  if (firebase && has_source) return canonical ? CLI_FUNCTION_SOURCE_SHADOWED : CLI_FUNCTION_SOURCE_FIREBASE;
  return canonical ? CLI_FUNCTION_SOURCE_CANONICAL : CLI_FUNCTION_SOURCE_NONE;
}

#define CLI_FIELD_NULL 0U
#define CLI_FIELD_REDACTED 1U
#define CLI_FIELD_TEXT 2U

/* A non-null secret is never emitted, even if the supplied value is not a string. */
static inline uint32_t cli_provider_field(bool secret, bool present, bool null_value, bool string_value)
  _ensures(return == (!present || null_value ? 0 : secret ? 1 : string_value ? 2 : 0))
  _ensures((return == 1) == (secret && present && !null_value))
  _ensures(return == 2 ==> !secret && present && string_value)
{
  if (!present || null_value) return CLI_FIELD_NULL;
  if (secret) return CLI_FIELD_REDACTED;
  return string_value ? CLI_FIELD_TEXT : CLI_FIELD_NULL;
}

/* With no responseType object, only the ID token is selected. The empty object selects nothing. */
static inline void cli_response_types(bool present, bool code, bool id_token, bool token,
                                       _out bool *show_code, _out bool *show_id, _out bool *show_token)
  _ensures(*show_code == (present && code))
  _ensures(*show_id == (!present || id_token))
  _ensures(*show_token == (present && token))
{
  *show_code = present && code;
  *show_id = !present || id_token;
  *show_token = present && token;
}

#endif
