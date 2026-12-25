#ifndef FEMU_AUTHCFG_MFA_RULES_H
#define FEMU_AUTHCFG_MFA_RULES_H

#include "femu_auth_internal.h"
#include "pal.h"

typedef enum { CFG_MFA_NONE, CFG_MFA_ENUM, CFG_MFA_RANGE, CFG_MFA_SHAPE } cfg_mfa_error_t;

static inline bool cfg_mfa_shape(_out cfg_mfa_error_t *kind)
  _ensures(!return && *kind == 3)
{
  *kind = CFG_MFA_SHAPE;
  return false;
}

/* Only strict mode accepts numeric proto enums. A wrong JSON shape and an unknown enum name are distinct refusals. */
static inline cfg_mfa_error_t femu_authcfg_mfa_state(uint32_t kind, int64_t number, bool strict, bool disabled,
                                                      bool unspecified, bool enabled, bool mandatory, _out auth_mfa_state_t *state)
  _ensures(kind == 0 ==> return == 0 && *state == 0)
  _ensures(kind == 2 ==> return == (strict && number >= 0 && number <= 3 ? 0 : 3))
  _ensures(kind == 2 ==> *state == (!strict ? 0 : (number == 2 ? 1 : (number == 3 ? 2 : 0))))
  _ensures(kind == 4 ==> return == (disabled || unspecified || enabled || mandatory ? 0 : 1))
  _ensures(kind == 4 ==> *state == (disabled || unspecified ? 0 : (enabled ? 1 : (mandatory ? 2 : 0))))
  _ensures((kind != 0 && kind != 2 && kind != 4) ==> return == 3 && *state == 0)
{
  *state = AUTH_MFA_DISABLED;
  if (kind == 0U) return CFG_MFA_NONE;
  if (kind == 2U && strict) {
    if (number < 0 || number > 3) return CFG_MFA_SHAPE;
    if (number == 2) *state = AUTH_MFA_ENABLED;
    if (number == 3) *state = AUTH_MFA_MANDATORY;
    return CFG_MFA_NONE;
  }
  if (kind != 4U) return CFG_MFA_SHAPE;
  if (disabled || unspecified) return CFG_MFA_NONE;
  if (enabled) *state = AUTH_MFA_ENABLED;
  else if (mandatory) *state = AUTH_MFA_MANDATORY;
  else return CFG_MFA_ENUM;
  return CFG_MFA_NONE;
}

/* An unspecified provider leaves a previously enabled SMS provider alone. */
static inline bool femu_authcfg_mfa_provider(bool sms, bool unspecified, bool *enabled)
  _ensures(return == (sms || unspecified))
  _ensures(*enabled == (_old(*enabled) || sms))
{
  if (sms) *enabled = true;
  return sms || unspecified;
}

/* A missing interval uses zero. Strict mode alone accepts a decimal string. */
static inline cfg_mfa_error_t femu_authcfg_mfa_window(bool missing, bool integer, bool strict, bool decimal,
                                                       int64_t count, _out uint8_t *intervals)
  _ensures(return == (missing ? 0 : (!(integer || (strict && decimal)) ? 3 : (count < 0 || count > 10 ? 2 : 0))))
  _ensures(return == 0 && !missing ==> (_specint)*intervals == (_specint)count && *intervals <= 10)
  _ensures(missing || return != 0 ==> *intervals == 0)
{
  *intervals = 0U;
  if (missing) return CFG_MFA_NONE;
  if (!integer && !(strict && decimal)) return CFG_MFA_SHAPE;
  if (count < 0 || count > FEMU_AUTH_MAX_ADJACENT_INTERVALS) return CFG_MFA_RANGE;
  *intervals = (uint8_t)count;
  return CFG_MFA_NONE;
}

/* Each accepted TOTP entry replaces the previous one and preserves the top-level factors. */
static inline auth_mfa_config_t femu_authcfg_set_totp(auth_mfa_config_t config, auth_mfa_state_t state, uint8_t intervals)
  _ensures(return.state == config.state && return.phone_sms == config.phone_sms)
  _ensures(return.has_totp && return.totp_state == state && return.adjacent_intervals == intervals)
{
  auth_mfa_config_t result = config;
  result.has_totp = true;
  result.totp_state = state;
  result.adjacent_intervals = intervals;
  return result;
}

/* The profile has an extra UNSET state before the three stored enum values. */
static inline femu_mfa_state_t femu_authcfg_mfa_seed(auth_mfa_state_t state, uint32_t *explicit_keys)
  _ensures(return == (state == 2 ? 3 : (state == 1 ? 2 : 1)))
  _ensures(*explicit_keys == (_old(*explicit_keys) | 128))
{
  *explicit_keys |= 1U << (unsigned)FEMU_DEVDEF_AUTH_MFA_STATE;
  if (state == AUTH_MFA_MANDATORY) return FEMU_MFA_STATE_MANDATORY;
  if (state == AUTH_MFA_ENABLED) return FEMU_MFA_STATE_ENABLED;
  return FEMU_MFA_STATE_DISABLED;
}

/* A state-only PATCH keeps all provider settings, including when the state is absent. */
static inline auth_mfa_config_t femu_authcfg_update_state(auth_mfa_config_t current, bool present, auth_mfa_state_t state)
  _ensures(return.state == (present ? state : current.state))
  _ensures(return.phone_sms == current.phone_sms && return.has_totp == current.has_totp)
  _ensures(return.totp_state == current.totp_state && return.adjacent_intervals == current.adjacent_intervals)
{
  auth_mfa_config_t result = current;
  if (present) result.state = state;
  return result;
}

#endif
