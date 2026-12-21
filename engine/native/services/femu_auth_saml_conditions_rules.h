#ifndef FEMU_AUTH_SAML_CONDITIONS_RULES_H
#define FEMU_AUTH_SAML_CONDITIONS_RULES_H
#include "femu_svc_ascii.h"

static inline bool saml_subject_email(_array const uint8_t *email, size_t len)
  _requires(len <= email._length)
  _ensures(return == _exists(size_t at, at > 0 && at + 1 < len && email[at] == 64 &&
                              _forall(size_t j, (j < len && j != at) ==> email[j] != 64)))
{
  if (len < 3U) return false;
  size_t at = femu_svc_find(email, 0U, len, 64U);
  if (at == 0U || at == len || at + 1U == len) return false;
  return femu_svc_find(email, at + 1U, len, 64U) == len;
}

static inline bool saml_time_refused(bool lower, int32_t cmp)
  _ensures(return == (lower ? cmp < 0 : cmp >= 0))
{
  return lower ? cmp < 0 : cmp >= 0;
}

static inline uint32_t saml_correlation(bool needed, bool present, bool matched)
  _ensures(return == (!needed ? 0 : !present ? 1 : !matched ? 2 : 0))
{
  if (!needed) return 0U;
  if (!present) return 1U;
  return matched ? 0U : 2U;
}

static inline uint32_t saml_condition_failure(bool status, bool destination, bool issuer, bool restricted, bool allowed)
  _ensures(return == (!status ? 1 : !destination ? 2 : !issuer ? 3 : restricted && !allowed ? 4 : 0))
{
  if (!status) return 1U;
  if (!destination) return 2U;
  if (!issuer) return 3U;
  return restricted && !allowed ? 4U : 0U;
}
static inline bool saml_attribute_array(size_t values)
  _ensures(return == (values == 0 || values >= 2))
{
  return values != 1U;
}
#endif
