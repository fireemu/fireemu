#ifndef FEMU_AUTHCFG_POLICY_RULES_H
#define FEMU_AUTHCFG_POLICY_RULES_H

#include "femu_authcfg_policy.h"
#include "femu_authcfg_password_scan.h"
#include "femu_profile.h"

/* Convert the daemon seed to the same representation the Admin API writes. */
static inline cfg_policy_t femu_authcfg_seed_policy(femu_auth_pw_policy_t seed)
  _ensures(return.state == (seed.enforce ? 1 : 0) && return.force_upgrade_on_signin == seed.force_upgrade)
  _ensures(return.min_length == seed.min_length && return.has_max == seed.has_max_length && return.max_length == seed.max_length)
  _ensures(return.upper == seed.require_upper && return.lower == seed.require_lower && return.numeric == seed.require_numeric)
  _ensures(return.non_alphanumeric == seed.require_non_alnum && return.configured && return.min_length_written)
{
  cfg_policy_t p;
  p.state = seed.enforce ? CFG_POLICY_ENFORCE : CFG_POLICY_OFF;
  p.force_upgrade_on_signin = seed.force_upgrade;
  p.min_length = seed.min_length;
  p.has_max = seed.has_max_length;
  p.max_length = seed.max_length;
  p.upper = seed.require_upper;
  p.lower = seed.require_lower;
  p.numeric = seed.require_numeric;
  p.non_alphanumeric = seed.require_non_alnum;
  p.configured = true;
  p.min_length_written = true;
  return p;
}

typedef enum { FEMU_AUTHCFG_NO_VERSION = 0, FEMU_AUTHCFG_VERSION, FEMU_AUTHCFG_BAD_VERSION, FEMU_AUTHCFG_VERSION_COUNT } femu_authcfg_version_t;

/* An absent list is allowed only outside strict mode. The wrong type and the wrong count have different errors. */
static inline femu_authcfg_version_t femu_authcfg_version(bool required, bool missing, bool array, size_t count)
  _ensures(return == (missing ? (required ? 3 : 0) : (!array ? 2 : (count == 1 ? 1 : (required ? 3 : 2)))))
  _ensures(return == 1 ==> array && count == 1 && !missing)
{
  if (missing) return required ? FEMU_AUTHCFG_VERSION_COUNT : FEMU_AUTHCFG_NO_VERSION;
  if (!array) return FEMU_AUTHCFG_BAD_VERSION;
  if (count == 1U) return FEMU_AUTHCFG_VERSION;
  return required ? FEMU_AUTHCFG_VERSION_COUNT : FEMU_AUTHCFG_BAD_VERSION;
}

typedef enum { FEMU_AUTHCFG_LENGTH_OK = 0, FEMU_AUTHCFG_BAD_MIN, FEMU_AUTHCFG_LARGE_MAX, FEMU_AUTHCFG_SMALL_MAX } femu_authcfg_length_t;

static inline femu_authcfg_length_t femu_authcfg_length_error(int64_t minimum, bool has_max, int64_t maximum)
  _ensures(return == (minimum < 6 || minimum > 30 ? 1 : (!has_max ? 0 : (maximum > 4096 ? 2 : (maximum < minimum ? 3 : 0)))))
  _ensures(return == 0 ==> 6 <= minimum && minimum <= 30 && (!has_max || (minimum <= maximum && maximum <= 4096)))
{
  if (minimum < 6 || minimum > 30) return FEMU_AUTHCFG_BAD_MIN;
  if (!has_max) return FEMU_AUTHCFG_LENGTH_OK;
  if (maximum > 4096) return FEMU_AUTHCFG_LARGE_MAX;
  if (maximum < minimum) return FEMU_AUTHCFG_SMALL_MAX;
  return FEMU_AUTHCFG_LENGTH_OK;
}

/* Strict leaf updates start with an empty object when no policy has been written. */
typedef enum { FEMU_AUTHCFG_REPLACE = 0, FEMU_AUTHCFG_CONFLICT, FEMU_AUTHCFG_MERGE, FEMU_AUTHCFG_FRESH } femu_authcfg_update_t;

static inline femu_authcfg_update_t femu_authcfg_policy_update(bool whole, size_t fields, bool configured, bool strict)
  _ensures(return == (whole ? (fields == 1 ? 0 : 1) : (configured || !strict ? 2 : 3)))
{
  if (whole) return fields == 1U ? FEMU_AUTHCFG_REPLACE : FEMU_AUTHCFG_CONFLICT;
  if (configured || !strict) return FEMU_AUTHCFG_MERGE;
  return FEMU_AUTHCFG_FRESH;
}

/* A NANP number may also be interpreted as US regardless of its area code. */
static inline bool femu_authcfg_sms_denied(bool known, bool nanp, bool allowlist, bool populated, bool listed, bool us)
  _ensures(return == (!populated ? allowlist : known && ((allowlist && !listed && (!nanp || !us)) || (!allowlist && listed && (!nanp || us)))))
{
  if (!populated) return allowlist;
  if (!known) return false;
  if (allowlist) return !listed && (!nanp || !us);
  return listed && (!nanp || us);
}

static inline bool femu_authcfg_dynamic_unavailable(bool in_app, bool mobile, bool dynamic)
  _ensures(return == (in_app && mobile && dynamic))
{
  return in_app && mobile && dynamic;
}

static inline bool femu_authcfg_checks_password(cfg_policy_state_t state, bool sign_in, bool upgrade)
  _ensures(return == (state == 1 && (!sign_in || upgrade)))
{
  return state == CFG_POLICY_ENFORCE && (!sign_in || upgrade);
}

typedef struct {
  bool too_short;
  bool too_long;
  bool lower;
  bool upper;
  bool numeric;
  bool punctuation;
} femu_authcfg_violations_t;

static inline femu_authcfg_violations_t femu_authcfg_violations(cfg_policy_t p, femu_authcfg_password_t seen)
  _ensures(return.too_short == (seen.units < p.min_length))
  _ensures(return.too_long == (p.has_max && seen.units > p.max_length))
  _ensures(return.lower == (p.lower && !seen.lower) && return.upper == (p.upper && !seen.upper))
  _ensures(return.numeric == (p.numeric && !seen.digit) && return.punctuation == (p.non_alphanumeric && !seen.punct))
{
  femu_authcfg_violations_t missing;
  missing.too_short = seen.units < p.min_length;
  missing.too_long = p.has_max && seen.units > p.max_length;
  missing.lower = p.lower && !seen.lower;
  missing.upper = p.upper && !seen.upper;
  missing.numeric = p.numeric && !seen.digit;
  missing.punctuation = p.non_alphanumeric && !seen.punct;
  return missing;
}

typedef enum { FEMU_AUTHCFG_PASS = 0, FEMU_AUTHCFG_WEAK, FEMU_AUTHCFG_REQUIREMENTS } femu_authcfg_verdict_t;

/* On registration, the hard minimum takes precedence over individual policy violations. */
static inline femu_authcfg_verdict_t femu_authcfg_password_verdict(femu_authcfg_violations_t v, bool sign_in, int64_t units)
  _ensures((return == 0) == !(v.too_short || v.too_long || v.lower || v.upper || v.numeric || v.punctuation))
  _ensures((return == 1) == (!sign_in && v.too_short && units < 6))
  _ensures(return == 0 || return == 1 || return == 2)
{
  if (!sign_in && v.too_short && units < 6) return FEMU_AUTHCFG_WEAK;
  if (v.too_short || v.too_long || v.lower || v.upper || v.numeric || v.punctuation) return FEMU_AUTHCFG_REQUIREMENTS;
  return FEMU_AUTHCFG_PASS;
}

#endif
