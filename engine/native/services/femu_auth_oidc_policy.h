#ifndef FEMU_AUTH_OIDC_POLICY_H
#define FEMU_AUTH_OIDC_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_OIDC_IGNORE 0U
#define FEMU_OIDC_BAD_CASE 1U
#define FEMU_OIDC_SAML 2U
#define FEMU_OIDC_PROVIDER 3U
/* Fixture routing recognizes just two case-insensitive prefixes. Strict routing checks every ID for uppercase letters. */
static inline uint32_t femu_oidc_provider_mode(bool strict, bool oidc, bool saml, bool upper)
  _ensures(return == (!strict && !oidc && !saml ? 0 : (upper ? 1 : (saml ? 2 : 3))))
{
  if (!strict && !oidc && !saml) return FEMU_OIDC_IGNORE;
  if (upper) return FEMU_OIDC_BAD_CASE;
  if (saml) return FEMU_OIDC_SAML;
  return FEMU_OIDC_PROVIDER;
}

/* Prefer a token. Only a SAML fixture can supply identity in a standalone response. */
static inline uint32_t femu_oidc_fixture_credential(bool provider, bool token, bool saml, bool response)
  _ensures(return == (!provider ? 0 : (token ? 1 : (saml && response ? 2 : 0))))
{
  if (!provider) return 0U;
  if (token) return 1U;
  if (saml && response) return 2U;
  return 0U;
}

/* JSON SAML responses require a NameID. Optional attributes must be an object. */
static inline bool femu_oidc_fixture_saml_valid(bool response, bool name, bool attributes, bool object)
  _ensures(return == ((!response || name) && (!attributes || object)))
{
  return (!response || name) && (!attributes || object);
}

#define FEMU_OIDC_ALLOWED 0U
#define FEMU_OIDC_DISABLED 1U
#define FEMU_OIDC_UNREACHABLE 2U
#define FEMU_OIDC_NO_TOKEN 3U
/* Configuration errors precede a missing token. */
static inline uint32_t femu_oidc_issuer_state(bool enabled, bool issuer, bool token)
  _ensures(return == (!enabled ? 1 : (!issuer ? 2 : (!token ? 3 : 0))))
{
  if (!enabled) return FEMU_OIDC_DISABLED;
  if (!issuer) return FEMU_OIDC_UNREACHABLE;
  if (!token) return FEMU_OIDC_NO_TOKEN;
  return FEMU_OIDC_ALLOWED;
}

#define FEMU_OIDC_LOCAL_NOT_FOUND 1U
#define FEMU_OIDC_LOCAL_DISABLED 2U
/* A failed configuration lookup leaves the enabled value irrelevant. */
static inline uint32_t femu_oidc_local_config(bool found, bool enabled)
  _ensures(return == (!found ? 1 : (enabled ? 0 : 2)))
{
  if (!found) return FEMU_OIDC_LOCAL_NOT_FOUND;
  if (!enabled) return FEMU_OIDC_LOCAL_DISABLED;
  return FEMU_OIDC_ALLOWED;
}

/* The application accepts the configured signing algorithm with neither extension field present. */
static inline bool femu_oidc_header_ok(bool expected_algorithm, bool critical, bool explicit_payload_encoding)
  _ensures(return == (expected_algorithm && !critical && !explicit_payload_encoding))
{
  return expected_algorithm && !critical && !explicit_payload_encoding;
}

/* The local verifier needs a client ID and no additional nonempty credentials. */
static inline bool femu_oidc_id_token_only(size_t client, size_t access, size_t refresh)
  _ensures(return == (client > 0 && access == 0 && refresh == 0))
{
  if (client == 0U) return false;
  return access == 0U && refresh == 0U;
}

#define FEMU_OIDC_AUDIENCE_NONE 0U
#define FEMU_OIDC_AUDIENCE_ONE 1U
#define FEMU_OIDC_AUDIENCE_LIST 2U
/* A singleton audience is a one-element list. Other non-array values contribute nothing. */
static inline uint32_t femu_oidc_audiences(bool string, bool array, size_t count, _out size_t *items)
  _ensures(return == (string ? 1 : (array ? 2 : 0)))
  _ensures(*items == (string ? 1 : (array ? count : 0)))
{
  if (string) {
    *items = 1U;
    return FEMU_OIDC_AUDIENCE_ONE;
  }
  if (array) {
    *items = count;
    return FEMU_OIDC_AUDIENCE_LIST;
  }
  *items = 0U;
  return FEMU_OIDC_AUDIENCE_NONE;
}

/* Ignore non-string audience members. Once matched, later items cannot clear the decision. */
#define FEMU_OIDC_AUD_SKIP 0U
#define FEMU_OIDC_AUD_FIRST 1U
#define FEMU_OIDC_AUD_MORE 2U
static inline uint32_t femu_oidc_audience_step(bool text, bool equal, bool shown, bool *matched)
  _ensures(*matched == (_old(*matched) || (text && equal)))
  _ensures(return == (!text ? 0 : (shown ? 2 : 1)))
{
  if (!text) return FEMU_OIDC_AUD_SKIP;
  if (equal) *matched = true;
  return shown ? FEMU_OIDC_AUD_MORE : FEMU_OIDC_AUD_FIRST;
}

#define FEMU_OIDC_TIME_MALFORMED 1U
#define FEMU_OIDC_TIME_STALE 2U
/* Whole-second issue and expiry claims select a half-open validity interval. */
static inline uint32_t femu_oidc_claim_time(bool has_issue, bool has_expiry, int64_t issued, int64_t expires, int64_t now)
  _ensures(return == (!has_issue || !has_expiry ? 1 : (issued <= now && now < expires ? 0 : 2)))
  _ensures(return == 0 ==> issued < expires)
{
  if (!has_issue || !has_expiry) return FEMU_OIDC_TIME_MALFORMED;
  if (issued > now || expires <= now || expires <= issued) return FEMU_OIDC_TIME_STALE;
  return FEMU_OIDC_ALLOWED;
}

#define FEMU_OIDC_NONCE_NONE 0U
#define FEMU_OIDC_NONCE_MISSING 1U
#define FEMU_OIDC_NONCE_CHECK 2U
#define FEMU_OIDC_NONCE_RESUME 3U
/* A nonce-bearing response always needs the raw nonce. Only an original request can create a reservation. */
static inline uint32_t femu_oidc_nonce_action(bool claim, bool supplied, size_t length, bool resuming)
  _ensures(return == (!claim ? 0 : (!supplied || length == 0 ? 1 : (resuming ? 3 : 2))))
{
  if (!claim) return FEMU_OIDC_NONCE_NONE;
  if (!supplied || length == 0U) return FEMU_OIDC_NONCE_MISSING;
  if (resuming) return FEMU_OIDC_NONCE_RESUME;
  return FEMU_OIDC_NONCE_CHECK;
}

#define FEMU_OIDC_URI_UNKNOWN 1U
#define FEMU_OIDC_URI_MISSING 2U
#define FEMU_OIDC_URI_INVALID 3U
#define FEMU_OIDC_URI_DISABLED 4U
#define FEMU_OIDC_URI_SAML 5U
/* A missing configuration wins over URI errors. URI errors precede disabled-provider and unsupported-flow responses. */
static inline uint32_t femu_oidc_uri_check(bool found, bool present, size_t len, bool absolute, bool enabled, bool saml)
  _ensures(return == (!found ? 1 : (!present || len == 0 ? 2 : (!absolute ? 3 : (!enabled ? 4 : (saml ? 5 : 0))))))
{
  if (!found) return FEMU_OIDC_URI_UNKNOWN;
  if (!present || len == 0U) return FEMU_OIDC_URI_MISSING;
  if (!absolute) return FEMU_OIDC_URI_INVALID;
  if (!enabled) return FEMU_OIDC_URI_DISABLED;
  if (saml) return FEMU_OIDC_URI_SAML;
  return FEMU_OIDC_ALLOWED;
}

/* The configured endpoint and ID-token flow are both necessary for createAuthUri. */
static inline bool femu_oidc_endpoint(bool configured, size_t endpoint, bool id_token)
  _ensures(return == (configured && endpoint != 0 && id_token))
{
  return configured && endpoint != 0U && id_token;
}

#endif
