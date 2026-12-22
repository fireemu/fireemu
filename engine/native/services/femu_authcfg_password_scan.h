#ifndef FEMU_AUTHCFG_PASSWORD_SCAN_H
#define FEMU_AUTHCFG_PASSWORD_SCAN_H

#include "femu_auth_scan.h"

typedef struct {
  int64_t units;
  bool lower;
  bool upper;
  bool digit;
  bool punct;
} femu_authcfg_password_t;

/* The published list contains each ASCII punctuation character except '+' and '='. */
#define FEMU_AUTHCFG_PUNCT(c) (((c) >= 33 && (c) <= 42) || ((c) >= 44 && (c) <= 47) || \
                               ((c) >= 58 && (c) <= 60) || ((c) >= 62 && (c) <= 64) || \
                               ((c) >= 91 && (c) <= 96) || ((c) >= 123 && (c) <= 126))

static inline bool femu_authcfg_password_symbol(uint8_t b)
  _ensures(return == FEMU_AUTHCFG_PUNCT(b))
{
  if (b < '!' || b > '~' || b == '+' || b == '=') return false;
  if (b >= '0' && b <= '9') return false;
  if (b >= 'A' && b <= 'Z') return false;
  return b < 'a' || b > 'z';
}

/* Class membership uses ASCII bytes. Length counts UTF-16 units, including surrogate pairs. */
static inline femu_authcfg_password_t femu_authcfg_password_scan(_array const uint8_t *s, size_t len)
  _requires(len <= s._length && (_specint)len <= 4611686018427387903)
  _ensures((_specint)return.units == FEMU_AUTH_UNITS(s, len))
  _ensures(return.lower == _exists(size_t j, j < len && s[j] >= 97 && s[j] <= 122))
  _ensures(return.upper == _exists(size_t j, j < len && s[j] >= 65 && s[j] <= 90))
  _ensures(return.digit == _exists(size_t j, j < len && s[j] >= 48 && s[j] <= 57))
  _ensures(return.punct == _exists(size_t j, j < len && FEMU_AUTHCFG_PUNCT(s[j])))
{
  femu_authcfg_password_t result = {0};
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && (_specint)len <= 4611686018427387903)
    _invariant(0 <= result.units && (_specint)result.units <= 2 * (_specint)i)
    _invariant((_specint)result.units == FEMU_AUTH_UNITS(s, i))
    _invariant(result.lower == _exists(size_t j, j < i && s[j] >= 97 && s[j] <= 122))
    _invariant(result.upper == _exists(size_t j, j < i && s[j] >= 65 && s[j] <= 90))
    _invariant(result.digit == _exists(size_t j, j < i && s[j] >= 48 && s[j] <= 57))
    _invariant(result.punct == _exists(size_t j, j < i && FEMU_AUTHCFG_PUNCT(s[j])))
    _decreases(len - i)
  {
    uint8_t b = s[i];
    if (b >= 240U) result.units += 2;
    else if (b < 128U || b >= 192U) result.units += 1;
    if (b >= 'a' && b <= 'z') result.lower = true;
    if (b >= 'A' && b <= 'Z') result.upper = true;
    if (b >= '0' && b <= '9') result.digit = true;
    if (femu_authcfg_password_symbol(b)) result.punct = true;
    i++;
  }
  return result;
}

#undef FEMU_AUTHCFG_PUNCT

#endif
