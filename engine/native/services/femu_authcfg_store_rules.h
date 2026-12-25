#ifndef FEMU_AUTHCFG_STORE_RULES_H
#define FEMU_AUTHCFG_STORE_RULES_H

#include "femu_auth_internal.h"
#include "pal.h"

/* Live reads accept any pair of bytes and count only '1' as true. Exports require the canonical representation. */
static inline bool femu_authcfg_read_flags(_array const uint8_t *bytes, size_t len, bool exporting,
                                           _out bool *duplicates, _out bool *privacy)
  _requires(len <= bytes._length)
  _ensures(return == (len == 2 && (!exporting || ((bytes[0] == 48 || bytes[0] == 49) && (bytes[1] == 48 || bytes[1] == 49)))))
  _ensures(*duplicates == (return && bytes[0] == 49))
  _ensures(*privacy == (return && bytes[1] == 49))
{
  *duplicates = false;
  *privacy = false;
  if (len != 2U) return false;
  if (exporting && ((bytes[0] != '0' && bytes[0] != '1') || (bytes[1] != '0' && bytes[1] != '1'))) return false;
  *duplicates = bytes[0] == '1';
  *privacy = bytes[1] == '1';
  return true;
}

static inline void femu_authcfg_write_flags(_array uint8_t *bytes, bool duplicates, bool privacy)
  _requires(bytes._length == 2)
  _ensures(bytes._length == 2 && bytes[0] == (duplicates ? 49 : 48) && bytes[1] == (privacy ? 49 : 48))
{
  bytes[0] = duplicates ? (uint8_t)'1' : (uint8_t)'0';
  bytes[1] = privacy ? (uint8_t)'1' : (uint8_t)'0';
}

/* A malformed record turns off every factor, even when the profile would otherwise seed one. */
static inline auth_mfa_config_t femu_authcfg_read_mfa(_array const uint8_t *bytes, size_t len)
  _requires(len <= bytes._length)
  _ensures((len == 5 && bytes[0] <= 2 && bytes[3] <= 2 && (bytes[4] <= 10 || bytes[4] == 255)) ==>
           (return.state == bytes[0] && return.phone_sms == (bytes[1] != 0) && return.has_totp == (bytes[2] != 0) &&
            return.totp_state == bytes[3] && return.adjacent_intervals == bytes[4]))
  _ensures(!(len == 5 && bytes[0] <= 2 && bytes[3] <= 2 && (bytes[4] <= 10 || bytes[4] == 255)) ==>
           (return.state == 0 && !return.phone_sms && !return.has_totp && return.totp_state == 0 && return.adjacent_intervals == 0))
{
  auth_mfa_config_t config = {0};
  if (len == 5U && bytes[0] <= 2U && bytes[3] <= 2U &&
      (bytes[4] <= FEMU_AUTH_MAX_ADJACENT_INTERVALS || bytes[4] == FEMU_AUTH_ADJACENT_UNSET)) {
    config.state = (auth_mfa_state_t)bytes[0];
    config.phone_sms = bytes[1] != 0U;
    config.has_totp = bytes[2] != 0U;
    config.totp_state = (auth_mfa_state_t)bytes[3];
    config.adjacent_intervals = bytes[4];
  }
  return config;
}

static inline void femu_authcfg_write_mfa(_array uint8_t *bytes, uint8_t state, bool sms, bool totp, uint8_t totp_state, uint8_t window)
  _requires(bytes._length == 5)
  _ensures(bytes._length == 5 && bytes[0] == state && bytes[1] == (sms ? 1 : 0) &&
           bytes[2] == (totp ? 1 : 0) && bytes[3] == totp_state && bytes[4] == window)
{
  bytes[0] = state;
  bytes[1] = sms ? 1U : 0U;
  bytes[2] = totp ? 1U : 0U;
  bytes[3] = totp_state;
  bytes[4] = window;
}

static inline auth_mfa_config_t femu_authcfg_seed_mfa(uint32_t seed, bool configured, bool sms, bool totp,
                                                       auth_mfa_state_t totp_state, uint8_t window)
  _ensures(return.state == (seed == 3 ? 2 : (seed == 2 ? 1 : 0)))
  _ensures(return.phone_sms == (seed != 0 && (!configured || sms)))
  _ensures(return.has_totp == (seed != 0 && (!configured || totp)))
  _ensures(return.totp_state == (seed == 0 ? 0 : (configured ? totp_state : 1)))
  _ensures(return.adjacent_intervals == (seed == 0 ? 0 : (configured ? window : 255)))
{
  auth_mfa_config_t config = {0};
  if (seed == FEMU_MFA_STATE_UNSET) return config;
  config.state = seed == FEMU_MFA_STATE_MANDATORY ? AUTH_MFA_MANDATORY
                                                  : (seed == FEMU_MFA_STATE_ENABLED ? AUTH_MFA_ENABLED : AUTH_MFA_DISABLED);
  config.phone_sms = !configured || sms;
  config.has_totp = !configured || totp;
  config.totp_state = configured ? totp_state : AUTH_MFA_ENABLED;
  config.adjacent_intervals = configured ? window : FEMU_AUTH_ADJACENT_UNSET;
  return config;
}

/* A named project does not inherit provider settings from the process profile. */
static inline bool femu_authcfg_provider_enabled(bool named, uint32_t configured, bool fallback)
  _ensures(return == (named || configured == 0 ? fallback : configured == 2))
{
  if (named || configured == FEMU_TRISTATE_UNSET) return fallback;
  return configured == FEMU_TRISTATE_TRUE;
}

/* A project's explicit permissions replace both global switches, including a global refusal. */
static inline bool femu_authcfg_client_disabled(bool project, bool local, bool configured, bool global)
  _ensures(return == (project ? local : (configured && global)))
{
  return project ? local : configured && global;
}

#endif
