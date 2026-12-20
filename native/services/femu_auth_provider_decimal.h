#ifndef FEMU_AUTH_PROVIDER_DECIMAL_H
#define FEMU_AUTH_PROVIDER_DECIMAL_H
#include "femu_svc_decimal.h"

/* Both configuration stores read at most 19 decimal digits. Missing, empty and malformed values restart at one. */
#define FEMU_IDP_SEQUENCE_VALID(s, len) \
  (len > 0 && len <= 19 && _forall(size_t k, k < len ==> FEMU_SVC_DIGIT(s[k])) && FEMU_SVC_DECIMAL(s, 0, len) <= 9999999999999999999)

static inline uint64_t femu_idp_sequence(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(FEMU_IDP_SEQUENCE_VALID(s, len) ==> (_specint)return == FEMU_SVC_DECIMAL(s, 0, len))
  _ensures(!FEMU_IDP_SEQUENCE_VALID(s, len) ==> return == 1)
  _ensures(return <= 9999999999999999999)
{
  uint64_t value = 0U;
  if (len > 19U) return 1U;
  if (!femu_svc_decimal_bounded(s, 0U, len, 9999999999999999999ULL, &value)) return 1U;
  return value;
}

#endif
